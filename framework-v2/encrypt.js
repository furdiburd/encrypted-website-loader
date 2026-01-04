#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function generateKey() {
    return crypto.randomBytes(32).toString('hex');
}

function deriveKey(masterKey, keyId) {
    return crypto.createHash('sha256').update(masterKey + ':' + keyId).digest();
}

function encrypt(text, keyBuffer) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
    let encrypted = cipher.update(text, 'utf8');
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    const authTag = cipher.getAuthTag();
    const combined = Buffer.concat([iv, authTag, encrypted]);
    return combined.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

class FunctionExtractor {
    constructor(masterKey) {
        this.masterKey = masterKey;
        this.functionCounter = 0;
    }

    extractFunctions(code, sourceFile = 'bundle') {
        const functions = new Map();
        let modifiedCode = code;
        const topLevelFuncRegex = /(?:^|[\n\r;}\s])function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(([^)]*)\)\s*\{/g;
        const functionStarts = [];
        let match;
        
        while ((match = topLevelFuncRegex.exec(code)) !== null) {
            const beforeFunc = code.substring(0, match.index);
            const openBraces = (beforeFunc.match(/\{/g) || []).length;
            const closeBraces = (beforeFunc.match(/\}/g) || []).length;
            if (openBraces === closeBraces) {
                const funcStart = code.indexOf('function', match.index);
                functionStarts.push({
                    name: match[1],
                    params: match[2],
                    startIndex: funcStart,
                    headerEnd: funcStart + `function ${match[1]}(${match[2]}) {`.length - 1
                });
            }
        }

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

        for (const [name, info] of functions) {
            const proxyFunc = `function ${name}(${info.params}) { return __call("${name}", "${info.keyId}", [${info.params}]); }`;
            modifiedCode = modifiedCode.replace(info.fullMatch, proxyFunc);
        }

        return { functions, modifiedCode };
    }

    extractFunctionBody(code, openBraceIndex) {
        let braceCount = 1;
        let i = openBraceIndex + 1;
        const startIndex = openBraceIndex + 1;
        
        while (i < code.length && braceCount > 0) {
            const char = code[i];
            if (char === '"' || char === "'" || char === '`') {
                i = this.skipString(code, i, char);
                continue;
            }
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
            return { code: code.substring(startIndex, i - 1), endIndex: i - 1 };
        }
        return null;
    }

    skipString(code, startIndex, quote) {
        let i = startIndex + 1;
        while (i < code.length) {
            if (code[i] === '\\') { i += 2; continue; }
            if (code[i] === quote) return i + 1;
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

class HTMLProcessor {
    constructor(masterKey) {
        this.masterKey = masterKey;
        this.jsFiles = [];
        this.inlineScripts = [];
    }

    processHTML(htmlContent, basePath) {
        let processedHTML = htmlContent;
        const scriptSrcRegex = /<script[^>]*\ssrc=["']([^"']+)["'][^>]*>[\s\S]*?<\/script>/gi;
        let match;
        
        while ((match = scriptSrcRegex.exec(htmlContent)) !== null) {
            const src = match[1];
            if (!src.startsWith('http://') && !src.startsWith('https://') && !src.startsWith('//')) {
                this.jsFiles.push({ tag: match[0], src: src, fullPath: path.join(basePath, src) });
            }
        }

        const inlineScriptRegex = /<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/gi;
        let inlineIndex = 0;
        while ((match = inlineScriptRegex.exec(htmlContent)) !== null) {
            const content = match[1].trim();
            if (content && !match[0].includes('type="application/json"') && !match[0].includes('type="text/encrypted"')) {
                this.inlineScripts.push({ tag: match[0], content: content, index: inlineIndex++ });
            }
        }

        for (const jsFile of this.jsFiles) processedHTML = processedHTML.replace(jsFile.tag, '');
        for (const inline of this.inlineScripts) processedHTML = processedHTML.replace(inline.tag, '');
        processedHTML = processedHTML.replace(/(href|src|action)=(["'])\/(?!\/)/gi, '$1=$2');
        processedHTML = processedHTML.replace(/url\((["']?)\/(?!\/)/gi, 'url($1');
        return processedHTML;
    }
}

class WebsiteEncryptor {
    constructor(options = {}) {
        this.masterKey = options.masterKey || generateKey();
        this.keyServerUrl = options.keyServerUrl || 'http://localhost:3001/key';
        this.functionExtractor = new FunctionExtractor(this.masterKey);
    }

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

    processHTMLFile(htmlPath, inputDir, fileId) {
        const htmlContent = fs.readFileSync(htmlPath, 'utf8');
        const processor = new HTMLProcessor(this.masterKey);
        const strippedHTML = processor.processHTML(htmlContent, inputDir);
        const encryptedScripts = [];
        
        for (const jsFile of processor.jsFiles) {
            if (fs.existsSync(jsFile.fullPath)) {
                const jsContent = fs.readFileSync(jsFile.fullPath, 'utf8');
                const { functions, modifiedCode } = this.functionExtractor.extractFunctions(jsContent, `${fileId}_${path.basename(jsFile.src, '.js')}`);
                const scriptKeyId = `script_${fileId}_${path.basename(jsFile.src, '.js')}`;
                const keyBuffer = deriveKey(this.masterKey, scriptKeyId);
                encryptedScripts.push({
                    keyId: scriptKeyId,
                    encrypted: encrypt(modifiedCode, keyBuffer),
                    functions: Array.from(functions.entries()).map(([name, info]) => ({ name, keyId: info.keyId, encrypted: info.encrypted, params: info.params })),
                    source: jsFile.src
                });
            }
        }
        
        for (const inline of processor.inlineScripts) {
            const { functions, modifiedCode } = this.functionExtractor.extractFunctions(inline.content, `${fileId}_inline_${inline.index}`);
            const scriptKeyId = `script_${fileId}_inline_${inline.index}`;
            const keyBuffer = deriveKey(this.masterKey, scriptKeyId);
            encryptedScripts.push({
                keyId: scriptKeyId,
                encrypted: encrypt(modifiedCode, keyBuffer),
                functions: Array.from(functions.entries()).map(([name, info]) => ({ name, keyId: info.keyId, encrypted: info.encrypted, params: info.params })),
                source: `inline_${inline.index}`
            });
        }
        
        const htmlKeyId = `html_${fileId}`;
        const keyBuffer = deriveKey(this.masterKey, htmlKeyId);
        const encryptedHTML = encrypt(strippedHTML, keyBuffer);
        
        return { encryptedHTML, htmlKeyId, encryptedScripts, jsFiles: processor.jsFiles, inlineScripts: processor.inlineScripts };
    }

    async encryptWebsite(inputDir, outputDir) {
        console.log('🔐 Website Encryptor v2\n========================\n');
        if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
        
        const htmlFiles = this.findHTMLFiles(inputDir);
        if (htmlFiles.length === 0) throw new Error('No HTML files found in input directory');
        
        console.log(`📄 Found ${htmlFiles.length} HTML file(s) to encrypt\n`);
        let totalScripts = 0, totalFunctions = 0;

        for (const htmlFile of htmlFiles) {
            const fileId = path.basename(htmlFile.name, '.html');
            console.log(`🔒 Processing ${htmlFile.name}...`);
            const result = this.processHTMLFile(htmlFile.path, inputDir, fileId);
            
            for (const script of result.encryptedScripts) {
                totalFunctions += script.functions.length;
                console.log(`   📜 ${script.source} (${script.functions.length} functions)`);
            }
            totalScripts += result.encryptedScripts.length;
            
            const outputHTML = this.generateEncryptedPage(result.encryptedHTML, result.htmlKeyId, result.encryptedScripts);
            fs.writeFileSync(path.join(outputDir, htmlFile.name), outputHTML);
            console.log(`   ✅ Encrypted → ${htmlFile.name}\n`);
        }

        fs.writeFileSync(path.join(outputDir, 'master-key.txt'), this.masterKey);
        console.log('📁 Copying assets...');
        this.copyAssets(inputDir, outputDir, '');
        
        console.log('\n✅ Encryption complete!');
        console.log(`   Output: ${outputDir}`);
        console.log(`   HTML files: ${htmlFiles.length}`);
        console.log(`   Total scripts: ${totalScripts}`);
        console.log(`   Total functions: ${totalFunctions}`);
        console.log(`   Master Key: ${this.masterKey}`);
        console.log(`   Key Server URL: ${this.keyServerUrl}`);
        
        return { masterKey: this.masterKey, outputDir, htmlFilesCount: htmlFiles.length, scriptsCount: totalScripts, functionsCount: totalFunctions };
    }

    generateEncryptedPage(encryptedHTML, htmlKeyId, encryptedScripts) {
        const scriptsBundle = {}, functionsBundle = {};
        for (const script of encryptedScripts) {
            scriptsBundle[script.keyId] = script.encrypted;
            for (const func of script.functions) {
                functionsBundle[func.keyId] = { encrypted: func.encrypted, params: func.params, name: func.name };
            }
        }
        const scriptOrder = encryptedScripts.map(s => s.keyId);
        
        return `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Loading...</title>
    <style>
        #__loader{position:fixed;top:0;left:0;width:100%;height:100%;background:linear-gradient(135deg,#1a1a2e 0%,#16213e 100%);display:flex;flex-direction:column;justify-content:center;align-items:center;z-index:999999;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
        #__loader .spinner{width:60px;height:60px;border:4px solid rgba(255,255,255,0.1);border-top-color:#4f8cff;border-radius:50%;animation:spin 1s linear infinite}
        #__loader .status{color:#a0a0a0;margin-top:24px;font-size:14px;letter-spacing:0.5px}
        #__loader .error{color:#ff6b6b;margin-top:12px;font-size:13px;max-width:80%;text-align:center}
        #__loader .progress{width:200px;height:3px;background:rgba(255,255,255,0.1);border-radius:2px;margin-top:16px;overflow:hidden}
        #__loader .progress-bar{height:100%;background:#4f8cff;width:0%;transition:width 0.3s ease}
        #__loader .retry-btn{margin-top:20px;padding:12px 28px;background:#4f8cff;color:white;border:none;border-radius:6px;font-size:14px;cursor:pointer;opacity:0.5;transition:opacity 0.3s,transform 0.2s}
        #__loader .retry-btn:not(:disabled):hover{transform:scale(1.05)}
        #__loader .retry-btn:disabled{cursor:not-allowed}
        #__loader .retry-btn.ready{opacity:1}
        #__loader .retry-container{display:none;flex-direction:column;align-items:center}
        @keyframes spin{to{transform:rotate(360deg)}}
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
    <div id="__enc_html" style="display:none">${encryptedHTML}</div>
    <script id="__enc_scripts" type="application/json">${JSON.stringify(scriptsBundle)}</script>
    <script id="__enc_funcs" type="application/json">${JSON.stringify(functionsBundle)}</script>
    <script id="__script_order" type="application/json">${JSON.stringify(scriptOrder)}</script>
    <script>
    (function(){'use strict';const KEY_SERVER='${this.keyServerUrl}';const HTML_KEY_ID='${htmlKeyId}';const RETRY_COOLDOWN=15;const DEVTOOLS_CHECK_INTERVAL=1000;const HEALTH_ENDPOINT=KEY_SERVER.replace('/key','/health');const DEVTOOLS_OVERRIDE=location.search.includes('devtools=1');let masterKey=null;let retryCountdown=0;let retryTimer=null;let devtoolsOpen=false;const functionCache=new Map();const encryptedFunctions=JSON.parse(document.getElementById('__enc_funcs').textContent);
    function killPage(msg){document.body.innerHTML='<div style="position:fixed;top:0;left:0;width:100%;height:100%;background:#1a1a2e;display:flex;justify-content:center;align-items:center;color:#ff6b6b;font-family:sans-serif;font-size:18px;text-align:center;padding:20px;">'+msg+'</div>';masterKey=null;functionCache.clear()}
    function checkDevTools(){if(DEVTOOLS_OVERRIDE)return;const w=window.outerWidth-window.innerWidth>160;const h=window.outerHeight-window.innerHeight>160;if(w||h){if(!devtoolsOpen){devtoolsOpen=true;killPage('Access denied. Please close developer tools and refresh the page.')}}};
    function detectDevTools(){if(DEVTOOLS_OVERRIDE)return;const el=new Image();Object.defineProperty(el,'id',{get:function(){devtoolsOpen=true;killPage('Access denied. Please close developer tools and refresh the page.')}});setInterval(()=>{devtoolsOpen=false;console.log('%c',el);console.clear()},DEVTOOLS_CHECK_INTERVAL);window.addEventListener('resize',checkDevTools);checkDevTools()}
    function setStatus(t){const e=document.querySelector('#__loader .status');if(e)e.textContent=t}
    function setProgress(p){const e=document.querySelector('#__loader .progress-bar');if(e)e.style.width=p+'%'}
    function setError(t){const e=document.querySelector('#__loader .error');if(e)e.textContent=t}
    function isOfflineCopy(){if(location.protocol==='file:'||location.origin==='null'||location.origin===''){killPage('Offline copies are blocked. Please open from the authorized server.');return true}return false}
    async function checkServerAvailability(){try{const r=await fetch(HEALTH_ENDPOINT,{method:'HEAD',cache:'no-store'});if(!r.ok)throw new Error('Health check '+r.status);return true}catch(e){try{const r2=await fetch(HEALTH_ENDPOINT,{method:'GET',cache:'no-store'});if(r2.ok)return true}catch(_){}setStatus('Connection failed');setError('Encry-DRM server offline, try again later');setProgress(0);const spinner=document.querySelector('#__loader .spinner');if(spinner)spinner.style.display='none';showRetry();return false}}
    function base64ToBytes(b){let s=b.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const bin=atob(s);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return bytes}
    async function deriveKey(keyId){const enc=new TextEncoder();const data=enc.encode(masterKey+':'+keyId);const hash=await crypto.subtle.digest('SHA-256',data);return await crypto.subtle.importKey('raw',hash,{name:'AES-GCM'},false,['decrypt'])}
    async function decrypt(enc,keyId){if(devtoolsOpen)throw new Error('Access denied');const key=await deriveKey(keyId);const data=base64ToBytes(enc);const iv=data.slice(0,12);const tag=data.slice(12,28);const ct=data.slice(28);const combined=new Uint8Array(ct.length+tag.length);combined.set(ct);combined.set(tag,ct.length);const dec=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,combined);return new TextDecoder().decode(dec)}
    window.__call=async function(name,keyId,args){if(devtoolsOpen)return;if(functionCache.has(keyId))return functionCache.get(keyId).apply(this,args);const fd=encryptedFunctions[keyId];if(!fd)return;try{const body=await decrypt(fd.encrypted,keyId);const fn=new Function(fd.params,body);functionCache.set(keyId,fn);delete encryptedFunctions[keyId];return fn.apply(this,args)}catch(e){throw e}};
    window.__callSync=function(name,keyId,args){if(devtoolsOpen)return;if(functionCache.has(keyId))return functionCache.get(keyId).apply(this,args);window.__call(name,keyId,args);return};
    window.__preload=async function(keyId){if(devtoolsOpen)return;if(functionCache.has(keyId))return;const fd=encryptedFunctions[keyId];if(!fd)return;const body=await decrypt(fd.encrypted,keyId);const fn=new Function(fd.params,body);functionCache.set(keyId,fn);delete encryptedFunctions[keyId]};
    async function fetchKey(){setStatus('Requesting access key...');setProgress(10);try{const r=await fetch(KEY_SERVER,{method:'GET',credentials:'include'});if(!r.ok)throw new Error('Server returned '+r.status);const d=await r.json();return d.key}catch(e){throw new Error('Cannot connect to key server: '+e.message)}}
    async function decryptHTML(){setStatus('Decrypting content...');setProgress(30);return await decrypt(document.getElementById('__enc_html').textContent,HTML_KEY_ID)}
    async function decryptAndRunScripts(){setStatus('Loading scripts...');const bundle=JSON.parse(document.getElementById('__enc_scripts').textContent);const order=JSON.parse(document.getElementById('__script_order').textContent);const total=order.length;for(let i=0;i<order.length;i++){const keyId=order[i];setProgress(50+(i/total)*20);try{const code=await decrypt(bundle[keyId],keyId);const s=document.createElement('script');s.textContent=code;document.head.appendChild(s)}catch(e){}}}
    async function init(){try{if(isOfflineCopy())return;detectDevTools();if(devtoolsOpen)return;if(!(await checkServerAvailability()))return;masterKey=await fetchKey();setProgress(20);const html=await decryptHTML();setProgress(40);setStatus('Rendering page...');const parser=new DOMParser();const doc=parser.parseFromString(html,'text/html');const cdnScripts=[];for(const el of doc.head.children){if(el.tagName==='SCRIPT'){const src=el.getAttribute('src');if(src&&(src.startsWith('http://')||src.startsWith('https://')||src.startsWith('//')))cdnScripts.push(src)}else{document.head.appendChild(el.cloneNode(true))}}for(const el of doc.body.querySelectorAll('script[src]')){const src=el.getAttribute('src');if(src&&(src.startsWith('http://')||src.startsWith('https://')||src.startsWith('//'))){cdnScripts.push(src);el.remove()}}if(doc.title)document.title=doc.title;document.getElementById('__loader').style.display='none';document.getElementById('__enc_html').remove();document.body.insertAdjacentHTML('afterbegin',doc.body.innerHTML);setProgress(50);await decryptAndRunScripts();setProgress(70);if(cdnScripts.length>0){setStatus('Loading libraries...');await Promise.all(cdnScripts.map(src=>new Promise(resolve=>{const s=document.createElement('script');s.src=src;s.onload=resolve;s.onerror=()=>resolve();document.head.appendChild(s)})))}setProgress(90);document.getElementById('__enc_scripts').remove();document.getElementById('__enc_funcs').remove();document.getElementById('__script_order').remove();document.getElementById('__loader').remove();if(typeof bootstrap!=='undefined'){document.querySelectorAll('[data-bs-toggle="collapse"]').forEach(el=>new bootstrap.Collapse(el,{toggle:false}));document.querySelectorAll('[data-bs-toggle="dropdown"]').forEach(el=>new bootstrap.Dropdown(el));document.querySelectorAll('.modal').forEach(el=>new bootstrap.Modal(el));document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(el=>new bootstrap.Tooltip(el));document.querySelectorAll('[data-bs-toggle="popover"]').forEach(el=>new bootstrap.Popover(el))}setProgress(100);document.dispatchEvent(new Event('DOMContentLoaded'));window.dispatchEvent(new Event('load'))}catch(e){setStatus('Failed to load');setError(e.message);setProgress(0);showRetry()}}
    function showRetry(){const c=document.querySelector('#__loader .retry-container');const b=document.querySelector('#__loader .retry-btn');if(!c||!b)return;b.innerHTML='Retry (<span class="countdown"></span>s)';const cd=b.querySelector('.countdown');if(!cd)return;c.style.display='block';b.disabled=true;b.classList.remove('ready');retryCountdown=RETRY_COOLDOWN;cd.textContent=retryCountdown;if(retryTimer)clearInterval(retryTimer);retryTimer=setInterval(()=>{retryCountdown--;cd.textContent=retryCountdown;if(retryCountdown<=0){clearInterval(retryTimer);b.disabled=false;b.classList.add('ready');b.innerHTML='Retry Now'}},1000);b.onclick=function(){if(b.disabled)return;c.style.display='none';setStatus('Retrying...');setError('');setProgress(5);init()}}
    init()})();
    </script>
</body>
</html>`;
    }

    copyAssets(inputDir, outputDir, relativePath) {
        const items = fs.readdirSync(inputDir);
        for (const item of items) {
            const srcPath = path.join(inputDir, item);
            const destPath = path.join(outputDir, item);
            const stat = fs.statSync(srcPath);
            if (stat.isDirectory()) {
                if (!fs.existsSync(destPath)) fs.mkdirSync(destPath, { recursive: true });
                const newRelPath = relativePath ? `${relativePath}/${item}` : item;
                this.copyAssets(srcPath, destPath, newRelPath);
            } else if (item.endsWith('.html')) {
                continue;
            } else if (item.endsWith('.css')) {
                const css = fs.readFileSync(srcPath, 'utf8');
                fs.writeFileSync(destPath, this.processCSS(css, relativePath));
                console.log(`   ✓ ${item} (paths converted)`);
            } else if (!item.endsWith('.js') && item !== 'master-key.txt') {
                fs.copyFileSync(srcPath, destPath);
                console.log(`   ✓ ${item}`);
            }
        }
    }

    processCSS(css, relativePath) {
        const depth = relativePath ? relativePath.split('/').length : 0;
        const prefix = depth > 0 ? '../'.repeat(depth) : '';
        return css.replace(/url\((["']?)\/(?!\/)/gi, `url($1${prefix}`);
    }
}

async function main() {
    const args = process.argv.slice(2);
    if (args.length < 2) {
        console.log(`
🔐 Website Encryptor v2

Usage: node encrypt.js <input-dir> <output-dir> [options]

Options:
  --key-server <url>   URL of the key server (default: http://localhost:3001/key)

Examples:
  node encrypt.js ./my-website ./my-website-encrypted
  node encrypt.js ./site ./out --key-server https://keys.example.com/key
        `);
        process.exit(1);
    }
    
    const inputDir = path.resolve(args[0]);
    const outputDir = path.resolve(args[1]);
    let keyServerUrl = 'http://localhost:3001/key';
    
    for (let i = 2; i < args.length; i++) {
        if (args[i] === '--key-server' && args[i + 1]) { keyServerUrl = args[i + 1]; i++; }
        else if (!args[i].startsWith('--')) keyServerUrl = args[i];
    }
    
    if (!fs.existsSync(inputDir)) {
        console.error(`Error: Input directory not found: ${inputDir}`);
        process.exit(1);
    }
    
    const encryptor = new WebsiteEncryptor({ keyServerUrl });
    await encryptor.encryptWebsite(inputDir, outputDir);
}

main().catch(e => { console.error('Error:', e); process.exit(1); });
