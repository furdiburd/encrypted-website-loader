#!/usr/bin/env node
const http = require('http');
const fs = require('fs');
const url = require('url');

const config = {
    port: process.env.KEY_SERVER_PORT || 3001,
    keys: {},
    cors: { enabled: true, allowedOrigins: ['*'] },
    rateLimit: { enabled: true, windowMs: 60000, maxRequests: 30 },
    domainValidation: { enabled: false, allowedDomains: [] }
};

const rateLimitStore = new Map();
setInterval(() => {
    const now = Date.now();
    for (const [ip, data] of rateLimitStore.entries()) {
        if (now - data.windowStart > config.rateLimit.windowMs) rateLimitStore.delete(ip);
    }
}, 60000);

function checkRateLimit(ip) {
    if (!config.rateLimit.enabled) return true;
    const now = Date.now();
    let data = rateLimitStore.get(ip);
    if (!data || now - data.windowStart > config.rateLimit.windowMs) {
        data = { windowStart: now, count: 0 };
        rateLimitStore.set(ip, data);
    }
    data.count++;
    return data.count <= config.rateLimit.maxRequests;
}

function getClientIP(req) {
    return req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress || 'unknown';
}

function setCORSHeaders(res, origin) {
    if (!config.cors.enabled) return;
    const allowed = config.cors.allowedOrigins.includes('*') ? origin || '*' : config.cors.allowedOrigins.includes(origin) ? origin : null;
    if (allowed) {
        res.setHeader('Access-Control-Allow-Origin', allowed);
        res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
        res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
}

function handleKeyRequest(req, res) {
    const clientIP = getClientIP(req);
    const origin = req.headers.origin || req.headers.referer;
    setCORSHeaders(res, origin);
    
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
    if (!checkRateLimit(clientIP)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Too many requests' }));
        console.log(`[${new Date().toISOString()}] Rate limited: ${clientIP}`);
        return;
    }
    
    const parsedUrl = url.parse(req.url, true);
    const siteId = parsedUrl.query.site || 'default';
    
    if (config.domainValidation.enabled) {
        const requestDomain = origin ? new URL(origin).hostname : null;
        if (!config.domainValidation.allowedDomains.includes(requestDomain)) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Domain not authorized' }));
            return;
        }
    }
    
    let key = config.keys[siteId] || config.keys['default'];
    if (!key) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Key not found for site' }));
        return;
    }
    
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ key, site: siteId, timestamp: Date.now() }));
    console.log(`[${new Date().toISOString()}] Key provided for site: ${siteId} to ${clientIP}`);
}

function handleHealthCheck(req, res) {
    const origin = req.headers.origin || req.headers.referer;
    setCORSHeaders(res, origin);
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', uptime: process.uptime(), sites: Object.keys(config.keys).length }));
}

const server = http.createServer((req, res) => {
    const parsedUrl = url.parse(req.url, true);
    if (parsedUrl.pathname === '/key') handleKeyRequest(req, res);
    else if (parsedUrl.pathname === '/health') handleHealthCheck(req, res);
    else { res.writeHead(404, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: 'Not found' })); }
});

function main() {
    const args = process.argv.slice(2);
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--port' && args[i + 1]) { config.port = parseInt(args[i + 1]); i++; }
        else if (args[i] === '--key' && args[i + 1]) { config.keys['default'] = args[i + 1]; i++; }
        else if (args[i] === '--key-file' && args[i + 1]) {
            if (fs.existsSync(args[i + 1])) config.keys['default'] = fs.readFileSync(args[i + 1], 'utf8').trim();
            else { console.error(`Error: Could not load key from file: ${args[i + 1]}`); process.exit(1); }
            i++;
        }
        else if (args[i] === '--site-key' && args[i + 1] && args[i + 2]) { config.keys[args[i + 1]] = args[i + 2]; i += 2; }
        else if (args[i] === '--allowed-origins' && args[i + 1]) { config.cors.allowedOrigins = args[i + 1].split(','); i++; }
        else if (args[i] === '--help') {
            console.log(`
Key Server for Encrypted Websites

Usage: node server.js [options]

Options:
  --port <port>              Server port (default: 3001)
  --key <key>                Set the default master key
  --key-file <path>          Load master key from file
  --site-key <site> <key>    Set key for a specific site
  --allowed-origins <list>   Comma-separated list of allowed origins

Examples:
  node server.js --key abc123
  node server.js --key-file ./master-key.txt --port 8080
            `);
            process.exit(0);
        }
    }
    
    if (Object.keys(config.keys).length === 0) console.log('⚠️  No keys configured. Use --key or --key-file to set a key.\n');
    
    server.listen(config.port, () => {
        console.log(`
🔑 Key Server Running
=====================
Port: ${config.port}
Endpoint: http://localhost:${config.port}/key
Health: http://localhost:${config.port}/health

Configured sites: ${Object.keys(config.keys).join(', ') || '(none)'}
CORS: ${config.cors.enabled ? 'enabled' : 'disabled'}
Rate limiting: ${config.rateLimit.enabled ? `${config.rateLimit.maxRequests} req/${config.rateLimit.windowMs/1000}s` : 'disabled'}
        `);
    });
}

main();
