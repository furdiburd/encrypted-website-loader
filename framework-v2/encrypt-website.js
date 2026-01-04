#!/usr/bin/env node

/**
 * Website Encryptor v2
 * 
 * Features:
 * - Encrypts entire HTML content
 * - Bundles and encrypts all JavaScript (whole scripts encrypted)
 * - Generates single output file with loader
 * - Requires remote key server to decrypt (blocks offline viewing)
 * - Per-script encryption with unique keys
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ============================================
// ENCRYPTION UTILITIES
// ============================================

function generateKey() {
    return crypto.randomBytes(32).toString('hex');
}

function deriveKey(masterKey, keyId) {
    return crypto.createHash('sha256')
        .update(masterKey + ':' + keyId)
        .digest();
}

function encrypt(text, keyBuffer) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
    
    let encrypted = cipher.update(text, 'utf8');
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    
    const authTag = cipher.getAuthTag();
    
    // Format: iv (12 bytes) + authTag (16 bytes) + ciphertext
    const combined = Buffer.concat([iv, authTag, encrypted]);
    
    // Use base64url-safe encoding
    return combined.toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

// ============================================
// REGEX-BASED FUNCTION EXTRACTOR
// ============================================

class FunctionExtractor {
    constructor(masterKey) {
        this.masterKey = masterKey;
        this.functionCounter = 0;
    }

    /**
     * Extract ONLY top-level functions using regex
     * Nested functions (inside callbacks, IIFEs, etc.) are left in place
     * to preserve closure scope
     */
    extractFunctions(code, sourceFile = 'bundle') {
        const functions = new Map();
        let modifiedCode = code;
        
        // Only match functions at the start of a line or after certain tokens
        // This helps avoid nested functions
        // Pattern: function name(...) { at the start of line or after ; } or top of file
        const topLevelFuncRegex = /(?:^|[\n\r;}\s])function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(([^)]*)\)\s*\{/g;
        
        // Find all potential top-level function positions
        const functionStarts = [];
        let match;
        
        while ((match = topLevelFuncRegex.exec(code)) !== null) {
            // Check if this function is at top level by counting braces before it
            const beforeFunc = code.substring(0, match.index);
            const openBraces = (beforeFunc.match(/\{/g) || []).length;
            const closeBraces = (beforeFunc.match(/\}/g) || []).length;
            
            // Only extract if we're at top level (brace count is 0)
            // This is a simple heuristic - not perfect but good enough
            if (openBraces === closeBraces) {
                // Find the actual start of 'function' keyword
                const funcStart = code.indexOf('function', match.index);
                functionStarts.push({
                    name: match[1],
                    params: match[2],
                    startIndex: funcStart,
                    headerEnd: funcStart + `function ${match[1]}(${match[2]}) {`.length - 1
                });
            }
        }

        // For each top-level function, find matching closing brace and extract body
        for (const func of functionStarts) {
            const body = this.extractFunctionBody(code, func.headerEnd);
            if (body) {
                const keyId = `fn_${sourceFile}_${func.name}_${this.functionCounter++}`;
                const keyBuffer = deriveKey(this.masterKey, keyId);
                
                functions.set(func.name, {
                    name: func.name,
                    params: func.params,
                    body: body.code,
                    encrypted: encrypt(body.code, keyBuffer),
                    keyId: keyId,
                    fullMatch: code.substring(func.startIndex, body.endIndex + 1)
                });
            }
        }

        // Replace top-level functions with proxy stubs
        for (const [name, info] of functions) {
            const proxyFunc = `function ${name}(${info.params}) { return __call("${name}", "${info.keyId}", [${info.params}]); }`;
            modifiedCode = modifiedCode.replace(info.fullMatch, proxyFunc);
        }

        return { functions, modifiedCode };
    }

    /**
     * Extract function body by matching braces
     */
    extractFunctionBody(code, openBraceIndex) {
        let braceCount = 1;
        let i = openBraceIndex + 1;
        const startIndex = openBraceIndex + 1;
        
        while (i < code.length && braceCount > 0) {
            const char = code[i];
            
            // Skip strings
            if (char === '"' || char === "'" || char === '`') {
                i = this.skipString(code, i, char);
                continue;
            }
            
            // Skip comments
            if (char === '/' && code[i + 1] === '/') {
                i = code.indexOf('\n', i);
                if (i === -1) i = code.length;
                continue;
            }
            if (char === '/' && code[i + 1] === '*') {
                i = code.indexOf('*/', i) + 2;
                if (i === 1) i = code.length;
                continue;
            }
            
            if (char === '{') braceCount++;
            if (char === '}') braceCount--;
            
            i++;
        }
        
        if (braceCount === 0) {
            return {
                code: code.substring(startIndex, i - 1),
                endIndex: i - 1
            };
        }
        
        return null;
    }

    /**
     * Skip over a string literal
     */
    skipString(code, startIndex, quote) {
        let i = startIndex + 1;
        while (i < code.length) {
            if (code[i] === '\\') {
                i += 2; // Skip escape sequence
                continue;
            }
            if (code[i] === quote) {
                return i + 1;
            }
            // Handle template literal interpolation
            if (quote === '`' && code[i] === '$' && code[i + 1] === '{') {
                i += 2;
                let braceCount = 1;
                while (i < code.length && braceCount > 0) {
                    if (code[i] === '{') braceCount++;
                    if (code[i] === '}') braceCount--;
                    i++;
                }
                continue;
            }
            i++;
        }
        return i;
    }
}

// ============================================
// HTML PROCESSOR
// ============================================

class HTMLProcessor {
    constructor(masterKey) {
        this.masterKey = masterKey;
        this.jsFiles = [];
        this.inlineScripts = [];
    }

    /**
     * Process HTML file: extract scripts, encrypt content
     */
    processHTML(htmlContent, basePath) {
        let processedHTML = htmlContent;
        
        // Extract external script sources (excluding CDN scripts)
        const scriptSrcRegex = /<script[^>]*\ssrc=["']([^"']+)["'][^>]*>[\s\S]*?<\/script>/gi;
        let match;
        while ((match = scriptSrcRegex.exec(htmlContent)) !== null) {
            const src = match[1];
            // Skip CDN/external scripts
            if (!src.startsWith('http://') && !src.startsWith('https://') && !src.startsWith('//')) {
                this.jsFiles.push({
                    tag: match[0],
                    src: src,
                    fullPath: path.join(basePath, src)
                });
            }
        }

        // Extract inline scripts (non-external)
        const inlineScriptRegex = /<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/gi;
        let inlineIndex = 0;
        while ((match = inlineScriptRegex.exec(htmlContent)) !== null) {
            const content = match[1].trim();
            if (content && !match[0].includes('type="application/json"') && !match[0].includes('type="text/encrypted"')) {
                this.inlineScripts.push({
                    tag: match[0],
                    content: content,
                    index: inlineIndex++
                });
            }
        }

        // IMPORTANT: Remove scripts BEFORE converting paths
        // Otherwise the stored tag won't match after path conversion
        for (const jsFile of this.jsFiles) {
            processedHTML = processedHTML.replace(jsFile.tag, '');
        }
        for (const inline of this.inlineScripts) {
            processedHTML = processedHTML.replace(inline.tag, '');
        }

        // Convert absolute paths to relative paths (remove leading /)
        // This makes the site portable - works from any directory
        // Matches href="/...", src="/...", action="/..." but NOT href="//" (protocol-relative)
        processedHTML = processedHTML.replace(
            /(href|src|action)=(["'])\/(?!\/)/gi,
            '$1=$2'
        );
        // Also handle url(/...) in inline styles
        processedHTML = processedHTML.replace(
            /url\((["']?)\/(?!\/)/gi,
            'url($1'
        );

        return processedHTML;
    }

    /**
     * Encrypt the HTML content
     */
    encryptHTML(html) {
        const keyId = 'html_content';
        const keyBuffer = deriveKey(this.masterKey, keyId);
        return {
            encrypted: encrypt(html, keyBuffer),
            keyId: keyId
        };
    }
}

// ============================================
// MAIN ENCRYPTOR
// ============================================

class WebsiteEncryptor {
    constructor(options = {}) {
        this.masterKey = options.masterKey || generateKey();
        this.keyServerUrl = options.keyServerUrl || 'http://localhost:3001/key';
        this.functionExtractor = new FunctionExtractor(this.masterKey);
        this.htmlProcessor = new HTMLProcessor(this.masterKey);
    }

    /**
     * Find all HTML files in directory (non-recursive for main pages)
     */
    findHTMLFiles(dir) {
        const files = [];
        const items = fs.readdirSync(dir);
        for (const item of items) {
            const fullPath = path.join(dir, item);
            const stat = fs.statSync(fullPath);
            if (stat.isFile() && item.endsWith('.html')) {
                files.push({ name: item, path: fullPath });
            }
        }
        return files;
    }

    /**
     * Process a single HTML file - extract scripts, encrypt content
     */
    processHTMLFile(htmlPath, inputDir, fileId) {
        const htmlContent = fs.readFileSync(htmlPath, 'utf8');
        
        // Create a fresh HTML processor for each file
        const processor = new HTMLProcessor(this.masterKey);
        const strippedHTML = processor.processHTML(htmlContent, inputDir);
        
        // Collect scripts from this file
        const encryptedScripts = [];
        
        // Process external JS files
        for (const jsFile of processor.jsFiles) {
            if (fs.existsSync(jsFile.fullPath)) {
                const jsContent = fs.readFileSync(jsFile.fullPath, 'utf8');
                const { functions, modifiedCode } = this.functionExtractor.extractFunctions(
                    jsContent, 
                    `${fileId}_${path.basename(jsFile.src, '.js')}`
                );
                
                const scriptKeyId = `script_${fileId}_${path.basename(jsFile.src, '.js')}`;
                const keyBuffer = deriveKey(this.masterKey, scriptKeyId);
                
                encryptedScripts.push({
                    keyId: scriptKeyId,
                    encrypted: encrypt(modifiedCode, keyBuffer),
                    functions: Array.from(functions.entries()).map(([name, info]) => ({
                        name,
                        keyId: info.keyId,
                        encrypted: info.encrypted,
                        params: info.params
                    })),
                    source: jsFile.src
                });
            }
        }
        
        // Process inline scripts
        for (const inline of processor.inlineScripts) {
            const { functions, modifiedCode } = this.functionExtractor.extractFunctions(
                inline.content, 
                `${fileId}_inline_${inline.index}`
            );
            
            const scriptKeyId = `script_${fileId}_inline_${inline.index}`;
            const keyBuffer = deriveKey(this.masterKey, scriptKeyId);
            
            encryptedScripts.push({
                keyId: scriptKeyId,
                encrypted: encrypt(modifiedCode, keyBuffer),
                functions: Array.from(functions.entries()).map(([name, info]) => ({
                    name,
                    keyId: info.keyId,
                    encrypted: info.encrypted,
                    params: info.params
                })),
                source: `inline_${inline.index}`
            });
        }
        
        // Encrypt HTML
        const htmlKeyId = `html_${fileId}`;
        const keyBuffer = deriveKey(this.masterKey, htmlKeyId);
        const encryptedHTML = encrypt(strippedHTML, keyBuffer);
        
        return {
            encryptedHTML,
            htmlKeyId,
            encryptedScripts,
            jsFiles: processor.jsFiles,
            inlineScripts: processor.inlineScripts
        };
    }

    /**
     * Encrypt an entire website
     */
    async encryptWebsite(inputDir, outputDir) {
        console.log('🔐 Website Encryptor v2');
        console.log('========================\n');

        // Create output directory
        if (!fs.existsSync(outputDir)) {
            fs.mkdirSync(outputDir, { recursive: true });
        }

        // Find all HTML files
        const htmlFiles = this.findHTMLFiles(inputDir);
        if (htmlFiles.length === 0) {
            throw new Error('No HTML files found in input directory');
        }

        console.log(`📄 Found ${htmlFiles.length} HTML file(s) to encrypt\n`);

        let totalScripts = 0;
        let totalFunctions = 0;

        // Process each HTML file
        for (const htmlFile of htmlFiles) {
            const fileId = path.basename(htmlFile.name, '.html');
            console.log(`🔒 Processing ${htmlFile.name}...`);
            
            const result = this.processHTMLFile(htmlFile.path, inputDir, fileId);
            
            // Log script info
            for (const script of result.encryptedScripts) {
                const funcCount = script.functions.length;
                totalFunctions += funcCount;
                console.log(`   📜 ${script.source} (${funcCount} functions)`);
            }
            totalScripts += result.encryptedScripts.length;
            
            // Generate encrypted page
            const outputHTML = this.generateEncryptedPage(
                result.encryptedHTML, 
                result.htmlKeyId, 
                result.encryptedScripts
            );
            fs.writeFileSync(path.join(outputDir, htmlFile.name), outputHTML);
            console.log(`   ✅ Encrypted → ${htmlFile.name}\n`);
        }

        // Save master key for the key server
        fs.writeFileSync(path.join(outputDir, 'master-key.txt'), this.masterKey);

        // Copy non-JS, non-HTML assets
        console.log('📁 Copying assets...');
        this.copyAssets(inputDir, outputDir, '');
        
        console.log('\n✅ Encryption complete!');
        console.log(`   Output: ${outputDir}`);
        console.log(`   HTML files: ${htmlFiles.length}`);
        console.log(`   Total scripts: ${totalScripts}`);
        console.log(`   Total functions: ${totalFunctions}`);
        console.log(`   Master Key: ${this.masterKey}`);
        console.log(`   Key Server URL: ${this.keyServerUrl}`);
        
        return {
            masterKey: this.masterKey,
            outputDir: outputDir,
            htmlFilesCount: htmlFiles.length,
            scriptsCount: totalScripts,
            functionsCount: totalFunctions
        };
    }

    /**
     * Generate the encrypted page with loader
     */
    generateEncryptedPage(encryptedHTML, htmlKeyId, encryptedScripts) {
        // Build the scripts bundle
        const scriptsBundle = {};
        const functionsBundle = {};
        
        for (const script of encryptedScripts) {
            scriptsBundle[script.keyId] = script.encrypted;
            for (const func of script.functions) {
                functionsBundle[func.keyId] = {
                    encrypted: func.encrypted,
                    params: func.params,
                    name: func.name
                };
            }
        }
        
        // Order of script loading
        const scriptOrder = encryptedScripts.map(s => s.keyId);
        
        return `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Loading...</title>
    <style>
        #__loader {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            z-index: 999999;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        }
        #__loader .spinner {
            width: 60px;
            height: 60px;
            border: 4px solid rgba(255,255,255,0.1);
            border-top-color: #4f8cff;
            border-radius: 50%;
            animation: spin 1s linear infinite;
        }
        #__loader .spinner.hidden {
            display: none;
        }
        #__loader .status {
            color: #a0a0a0;
            margin-top: 24px;
            font-size: 14px;
            letter-spacing: 0.5px;
        }
        #__loader .error {
            color: #ff6b6b;
            margin-top: 12px;
            font-size: 13px;
            max-width: 80%;
            text-align: center;
        }
        #__loader .progress {
            width: 200px;
            height: 3px;
            background: rgba(255,255,255,0.1);
            border-radius: 2px;
            margin-top: 16px;
            overflow: hidden;
        }
        #__loader .progress-bar {
            height: 100%;
            background: #4f8cff;
            width: 0%;
            transition: width 0.3s ease;
        }
        #__loader .retry-btn {
            margin-top: 20px;
            padding: 12px 28px;
            background: #4f8cff;
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 14px;
            cursor: pointer;
            opacity: 0.5;
            transition: opacity 0.3s, transform 0.2s;
        }
        #__loader .retry-btn:not(:disabled):hover {
            transform: scale(1.05);
        }
        #__loader .retry-btn:disabled {
            cursor: not-allowed;
        }
        #__loader .retry-btn.ready {
            opacity: 1;
        }
        #__loader .retry-container {
            display: none;
            flex-direction: column;
            align-items: center;
        }
        #__loader .retry-container.visible {
            display: flex;
        }
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div id="__loader">
        <div class="spinner"></div>
        <div class="status">Connecting to server...</div>
        <div class="progress"><div class="progress-bar"></div></div>
        <div class="error"></div>
        <div class="retry-container">
            <button class="retry-btn" disabled>Retry (<span class="countdown">15</span>s)</button>
        </div>
    </div>

    <!-- Encrypted HTML content -->
    <div id="__enc_html" style="display:none">${encryptedHTML}</div>
    
    <!-- Encrypted scripts bundle -->
    <script id="__enc_scripts" type="application/json">${JSON.stringify(scriptsBundle)}</script>
    
    <!-- Encrypted functions bundle -->
    <script id="__enc_funcs" type="application/json">${JSON.stringify(functionsBundle)}</script>
    
    <!-- Script execution order -->
    <script id="__script_order" type="application/json">${JSON.stringify(scriptOrder)}</script>

    <script>
    (function() {
        'use strict';
        
        const KEY_SERVER = '${this.keyServerUrl}';
        const HTML_KEY_ID = '${htmlKeyId}';
        const RETRY_COOLDOWN = 15; // seconds
        
        let masterKey = null;
        let retryCountdown = 0;
        let retryTimer = null;
        const functionCache = new Map();
        const encryptedFunctions = JSON.parse(document.getElementById('__enc_funcs').textContent);
        
        // ============================================
        // UI HELPERS
        // ============================================
        
        function setStatus(text) {
            const el = document.querySelector('#__loader .status');
            if (el) el.textContent = text;
        }
        
        function setProgress(pct) {
            const el = document.querySelector('#__loader .progress-bar');
            if (el) el.style.width = pct + '%';
        }
        
        function setError(text) {
            const el = document.querySelector('#__loader .error');
            if (el) el.textContent = text;
        }
        
        // ============================================
        // CRYPTO UTILITIES
        // ============================================
        
        function base64ToBytes(base64) {
            let b64 = base64.replace(/-/g, '+').replace(/_/g, '/');
            while (b64.length % 4) b64 += '=';
            const binary = atob(b64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes;
        }
        
        async function deriveKey(keyId) {
            const encoder = new TextEncoder();
            const data = encoder.encode(masterKey + ':' + keyId);
            const hashBuffer = await crypto.subtle.digest('SHA-256', data);
            return await crypto.subtle.importKey(
                'raw', hashBuffer, { name: 'AES-GCM' }, false, ['decrypt']
            );
        }
        
        async function decrypt(encryptedBase64, keyId) {
            const key = await deriveKey(keyId);
            const data = base64ToBytes(encryptedBase64);
            
            const iv = data.slice(0, 12);
            const authTag = data.slice(12, 28);
            const ciphertext = data.slice(28);
            
            const combined = new Uint8Array(ciphertext.length + authTag.length);
            combined.set(ciphertext);
            combined.set(authTag, ciphertext.length);
            
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv }, key, combined
            );
            
            return new TextDecoder().decode(decrypted);
        }
        
        // ============================================
        // FUNCTION EXECUTION SYSTEM
        // ============================================
        
        // Global function caller - decrypts on demand and executes
        window.__call = async function(name, keyId, args) {
            // Check cache first
            if (functionCache.has(keyId)) {
                return functionCache.get(keyId).apply(this, args);
            }
            
            const funcData = encryptedFunctions[keyId];
            if (!funcData) {
                console.error('[Encrypted] Function not found:', name);
                return undefined;
            }
            
            try {
                // Decrypt the function body
                const bodyCode = await decrypt(funcData.encrypted, keyId);
                
                // Create the function dynamically
                const func = new Function(funcData.params, bodyCode);
                
                // Cache it
                functionCache.set(keyId, func);
                
                // Delete encrypted version (one-way decryption)
                delete encryptedFunctions[keyId];
                
                // Execute and return result
                return func.apply(this, args);
            } catch (e) {
                console.error('[Encrypted] Failed to execute:', name, e);
                throw e;
            }
        };
        
        // Synchronous version (only works for already-cached functions)
        window.__callSync = function(name, keyId, args) {
            if (functionCache.has(keyId)) {
                return functionCache.get(keyId).apply(this, args);
            }
            // Queue async decryption and warn
            window.__call(name, keyId, args);
            console.warn('[Encrypted] Function not cached, async call queued:', name);
            return undefined;
        };
        
        // Pre-decrypt a function (for functions called synchronously)
        window.__preload = async function(keyId) {
            if (functionCache.has(keyId)) return;
            
            const funcData = encryptedFunctions[keyId];
            if (!funcData) return;
            
            const bodyCode = await decrypt(funcData.encrypted, keyId);
            const func = new Function(funcData.params, bodyCode);
            functionCache.set(keyId, func);
            delete encryptedFunctions[keyId];
        };
        
        // ============================================
        // INITIALIZATION
        // ============================================
        
        async function fetchKey() {
            setStatus('Requesting access key...');
            setProgress(10);
            
            try {
                const response = await fetch(KEY_SERVER, {
                    method: 'GET',
                    credentials: 'include'
                });
                
                if (!response.ok) {
                    throw new Error('Server returned ' + response.status);
                }
                
                const data = await response.json();
                return data.key;
            } catch (e) {
                throw new Error('Cannot connect to key server: ' + e.message);
            }
        }
        
        async function decryptHTML() {
            setStatus('Decrypting content...');
            setProgress(30);
            
            const encryptedHTML = document.getElementById('__enc_html').textContent;
            return await decrypt(encryptedHTML, HTML_KEY_ID);
        }
        
        async function decryptAndRunScripts() {
            setStatus('Loading scripts...');
            
            const scriptsBundle = JSON.parse(document.getElementById('__enc_scripts').textContent);
            const scriptOrder = JSON.parse(document.getElementById('__script_order').textContent);
            
            const total = scriptOrder.length;
            
            for (let i = 0; i < scriptOrder.length; i++) {
                const keyId = scriptOrder[i];
                setProgress(50 + (i / total) * 40);
                
                try {
                    const code = await decrypt(scriptsBundle[keyId], keyId);
                    
                    // Execute the script
                    const script = document.createElement('script');
                    script.textContent = code;
                    document.head.appendChild(script);
                    
                } catch (e) {
                    console.error('[Encrypted] Script error:', keyId, e);
                }
            }
        }
        
        async function init() {
            try {
                // Step 1: Fetch key from server
                masterKey = await fetchKey();
                setProgress(20);
                
                // Step 2: Decrypt HTML
                const html = await decryptHTML();
                setProgress(40);
                
                // Step 3: Parse and inject HTML
                setStatus('Rendering page...');
                const parser = new DOMParser();
                const doc = parser.parseFromString(html, 'text/html');
                
                // Collect CDN scripts to load later
                const cdnScripts = [];
                
                // Copy head elements (except scripts - we handle them separately)
                for (const el of doc.head.children) {
                    if (el.tagName === 'SCRIPT') {
                        const src = el.getAttribute('src');
                        // Keep CDN/external scripts to load after content injection
                        if (src && (src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//'))) {
                            cdnScripts.push(src);
                        }
                    } else {
                        document.head.appendChild(el.cloneNode(true));
                    }
                }
                
                // Also check body for CDN scripts
                for (const el of doc.body.querySelectorAll('script[src]')) {
                    const src = el.getAttribute('src');
                    if (src && (src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//'))) {
                        cdnScripts.push(src);
                        el.remove(); // Remove from body content
                    }
                }
                
                // Update title
                if (doc.title) document.title = doc.title;
                
                // Step 4: Hide loader and show content
                document.getElementById('__loader').style.display = 'none';
                document.getElementById('__enc_html').remove();
                
                // Insert body content
                const bodyContent = doc.body.innerHTML;
                document.body.insertAdjacentHTML('afterbegin', bodyContent);
                
                setProgress(50);
                
                // Step 5: Decrypt and run scripts
                await decryptAndRunScripts();
                setProgress(70);
                
                // Step 6: Load CDN scripts (like Bootstrap) and wait for them
                if (cdnScripts.length > 0) {
                    setStatus('Loading libraries...');
                    await Promise.all(cdnScripts.map(src => {
                        return new Promise((resolve, reject) => {
                            const script = document.createElement('script');
                            script.src = src;
                            script.onload = resolve;
                            script.onerror = () => {
                                console.warn('[Encrypted] Failed to load CDN script:', src);
                                resolve(); // Don't fail on CDN script errors
                            };
                            document.head.appendChild(script);
                        });
                    }));
                }
                setProgress(90);
                
                // Step 7: Cleanup
                document.getElementById('__enc_scripts').remove();
                document.getElementById('__enc_funcs').remove();
                document.getElementById('__script_order').remove();
                document.getElementById('__loader').remove();
                
                // Step 8: Re-initialize Bootstrap components (if Bootstrap is loaded)
                // Bootstrap 5 doesn't auto-initialize elements added after DOMContentLoaded
                if (typeof bootstrap !== 'undefined') {
                    // Initialize all collapse elements (accordions)
                    document.querySelectorAll('[data-bs-toggle="collapse"]').forEach(el => {
                        new bootstrap.Collapse(el, { toggle: false });
                    });
                    // Initialize all dropdowns
                    document.querySelectorAll('[data-bs-toggle="dropdown"]').forEach(el => {
                        new bootstrap.Dropdown(el);
                    });
                    // Initialize all modals
                    document.querySelectorAll('.modal').forEach(el => {
                        new bootstrap.Modal(el);
                    });
                    // Initialize all tooltips
                    document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(el => {
                        new bootstrap.Tooltip(el);
                    });
                    // Initialize all popovers
                    document.querySelectorAll('[data-bs-toggle="popover"]').forEach(el => {
                        new bootstrap.Popover(el);
                    });
                }
                
                setProgress(100);
                
                // Step 9: Fire DOMContentLoaded for any listeners
                document.dispatchEvent(new Event('DOMContentLoaded'));
                window.dispatchEvent(new Event('load'));
                
            } catch (e) {
                console.error('[Encrypted] Init failed:', e);
                setStatus('Failed to load');
                setError(e.message);
                setProgress(0);
                showRetry();
            }
        }
        
        function showRetry() {
            const container = document.querySelector('#__loader .retry-container');
            const btn = document.querySelector('#__loader .retry-btn');
            const countdownEl = btn.querySelector('.countdown');
            
            container.style.display = 'block';
            btn.disabled = true;
            btn.classList.remove('ready');
            retryCountdown = RETRY_COOLDOWN;
            countdownEl.textContent = retryCountdown;
            
            // Clear any existing timer
            if (retryTimer) clearInterval(retryTimer);
            
            retryTimer = setInterval(() => {
                retryCountdown--;
                countdownEl.textContent = retryCountdown;
                
                if (retryCountdown <= 0) {
                    clearInterval(retryTimer);
                    btn.disabled = false;
                    btn.classList.add('ready');
                    btn.innerHTML = 'Retry Now';
                }
            }, 1000);
            
            btn.onclick = function() {
                if (btn.disabled) return;
                container.style.display = 'none';
                setStatus('Retrying...');
                setError('');
                setProgress(5);
                init();
            };
        }
        
        // Start
        init();
    })();
    </script>
</body>
</html>`;
    }

    /**
     * Process other HTML files (not index.html) - convert absolute paths to relative
     */
    processOtherHTML(htmlContent) {
        let processed = htmlContent;
        
        // Convert absolute paths to relative paths (remove leading /)
        processed = processed.replace(
            /(href|src|action)=(["'])\/(?!\/)/gi,
            '$1=$2'
        );
        // Also handle url(/...) in inline styles
        processed = processed.replace(
            /url\((["']?)\/(?!\/)/gi,
            'url($1'
        );
        
        return processed;
    }

    /**
     * Copy non-JS assets to output directory
     * @param {string} inputDir - Source directory
     * @param {string} outputDir - Destination directory  
     * @param {string} relativePath - Path relative to root (e.g., '', 'css', 'css/nested')
     */
    copyAssets(inputDir, outputDir, relativePath) {
        const items = fs.readdirSync(inputDir);
        
        for (const item of items) {
            const srcPath = path.join(inputDir, item);
            const destPath = path.join(outputDir, item);
            const stat = fs.statSync(srcPath);
            
            if (stat.isDirectory()) {
                if (!fs.existsSync(destPath)) {
                    fs.mkdirSync(destPath, { recursive: true });
                }
                // Track the relative path depth
                const newRelativePath = relativePath ? `${relativePath}/${item}` : item;
                this.copyAssets(srcPath, destPath, newRelativePath);
            } else if (item.endsWith('.html')) {
                // Skip ALL HTML files - they are already encrypted and written
                // by the main encryptWebsite loop
                continue;
            } else if (item.endsWith('.css')) {
                // Process CSS files - convert absolute paths to relative
                const cssContent = fs.readFileSync(srcPath, 'utf8');
                const processedCSS = this.processCSS(cssContent, relativePath);
                fs.writeFileSync(destPath, processedCSS);
                console.log(`   ✓ ${item} (paths converted)`);
            } else if (!item.endsWith('.js') && item !== 'index.html' && item !== 'master-key.txt') {
                fs.copyFileSync(srcPath, destPath);
                console.log(`   ✓ ${item}`);
            }
        }
    }

    /**
     * Process CSS files - convert absolute paths to relative
     * CSS url() paths are resolved relative to the CSS file's location,
     * so we need to add the correct number of ../ prefixes
     * @param {string} cssContent - The CSS content
     * @param {string} relativePath - Path of CSS file relative to root (e.g., 'css' for /css/style.css)
     */
    processCSS(cssContent, relativePath) {
        // Calculate how many levels deep the CSS file is
        const depth = relativePath ? relativePath.split('/').length : 0;
        const prefix = depth > 0 ? '../'.repeat(depth) : '';
        
        // Convert url(/...) to url(../path) with correct prefix
        return cssContent.replace(
            /url\((["']?)\/(?!\/)/gi,
            `url($1${prefix}`
        );
    }
}

// ============================================
// CLI
// ============================================

async function main() {
    const args = process.argv.slice(2);
    
    if (args.length < 2) {
        console.log(`
🔐 Website Encryptor v2

Usage: node encrypt-website.js <input-dir> <output-dir> [options]

Arguments:
  input-dir       Directory containing the website to encrypt
  output-dir      Directory to output the encrypted website

Options:
  --key-server <url>   URL of the key server (default: http://localhost:3001/key)

Examples:
  node encrypt-website.js ./my-website ./my-website-encrypted
  node encrypt-website.js ./site ./out --key-server https://keys.example.com/key
        `);
        process.exit(1);
    }
    
    const inputDir = path.resolve(args[0]);
    const outputDir = path.resolve(args[1]);
    
    // Parse optional arguments
    let keyServerUrl = 'http://localhost:3001/key';
    
    for (let i = 2; i < args.length; i++) {
        if (args[i] === '--key-server' && args[i + 1]) {
            keyServerUrl = args[i + 1];
            i++;
        } else if (!args[i].startsWith('--')) {
            // Legacy: third positional arg is key server URL
            keyServerUrl = args[i];
        }
    }
    
    if (!fs.existsSync(inputDir)) {
        console.error(`Error: Input directory not found: ${inputDir}`);
        process.exit(1);
    }
    
    const encryptor = new WebsiteEncryptor({ keyServerUrl });
    await encryptor.encryptWebsite(inputDir, outputDir);
}

main().catch(e => {
    console.error('Error:', e);
    process.exit(1);
});
