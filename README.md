# Encrypted Website Loader

A framework for encrypting static websites. Content is encrypted with AES-256-GCM and requires a remote key server to decrypt, preventing offline viewing.

## Features

- AES-256-GCM encryption for HTML and JavaScript
- Per-function encryption with unique keys
- Remote key server requirement (blocks offline access)
- Automatic Bootstrap component re-initialization
- CSS/HTML path conversion for portability

## Requirements

- Node.js 16+

## Usage

### 1. Encrypt a website

```bash
cd framework-v2
node encrypt.js <input-dir> <output-dir> [--key-server <url>]
```

Example:
```bash
node encrypt.js ../my-site ../my-site-encrypted
```

Output includes:
- Encrypted HTML files
- Processed assets (CSS paths converted)
- `master-key.txt` for the key server

### 2. Start the key server

```bash
node server.js --key-file <path-to-master-key>
```

Example:
```bash
node server.js --key-file ../my-site-encrypted/master-key.txt
```

Options:
- `--port <port>` - Server port (default: 3001)
- `--key <key>` - Set master key directly
- `--key-file <path>` - Load master key from file
- `--allowed-origins <list>` - Comma-separated allowed origins

### 3. Serve the encrypted site

Use any static file server to serve the encrypted output directory.

```bash
npx serve ../my-site-encrypted
```

The site will only work when the key server is running.

## How it works

1. HTML content is encrypted and embedded in the page
2. JavaScript is bundled, with top-level functions encrypted separately
3. On page load, the browser fetches the decryption key from the server
4. Content is decrypted and rendered
5. Functions are decrypted on-demand when called

## File structure

```
framework-v2/
  encrypt.js    - Website encryptor CLI
  server.js     - Key distribution server
  package.json
```

## Security notes

- The key server should use HTTPS in production
- Configure `--allowed-origins` to restrict key access
- Rate limiting is enabled by default (30 req/min)
- The master key should be kept secure
