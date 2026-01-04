use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::Parser;
use rand::Rng;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(name = "js-encrypt")]
#[command(about = "Encrypt website JS with AES-256-GCM, zero visual overhead")]
struct Args {
    /// Input directory containing website files
    input: String,

    /// Output directory for encrypted website
    output: String,

    /// Key server URL (disguised endpoint)
    #[arg(long, default_value = "http://localhost:3001/api/config")]
    key_server: String,
}

fn generate_key() -> [u8; 32] {
    rand::thread_rng().gen()
}

fn encrypt(plaintext: &[u8], key: &[u8; 32]) -> String {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let nonce_bytes: [u8; 12] = rand::thread_rng().gen();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

    // Format: base64(nonce || ciphertext) - tag is appended by aes-gcm
    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    URL_SAFE_NO_PAD.encode(&combined)
}

fn derive_script_key(master_key: &[u8; 32], script_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master_key);
    hasher.update(b":");
    hasher.update(script_id.as_bytes());
    hasher.finalize().into()
}

fn generate_loader(key_server: &str) -> String {
    // Minimal obfuscated loader - key is wiped after use
    // Variable names are short/meaningless to reduce visibility
    format!(
        r#"(function(){{var _0x={{}},_1=null;async function _2(u){{var r=await fetch(u,{{credentials:'include'}});if(!r.ok)throw 0;var d=await r.json();return d.c||d.k||d.v}}function _3(s){{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a}}async function _4(m,i){{var e=new TextEncoder(),h=await crypto.subtle.digest('SHA-256',e.encode(m+':'+i));return await crypto.subtle.importKey('raw',h,{{name:'AES-GCM'}},false,['decrypt'])}}async function _5(c,i){{var k=await _4(_1,i),d=_3(c),n=d.slice(0,12),t=d.slice(12);var p=await crypto.subtle.decrypt({{name:'AES-GCM',iv:n}},k,t);return new TextDecoder().decode(p)}}async function _6(){{try{{_1=await _2('{0}');var s=document.querySelectorAll('script[data-e]');for(var i=0;i<s.length;i++){{var el=s[i],c=el.getAttribute('data-e'),id=el.getAttribute('data-i');if(c&&id){{var code=await _5(c,id);var ns=document.createElement('script');ns.textContent=code;el.parentNode.replaceChild(ns,el)}}}}_1=null}}catch(e){{}}}}if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',_6);else _6()}})();"#,
        key_server
    )
}

fn process_html(html: &str, master_key: &[u8; 32], file_id: &str, key_server: &str) -> String {
    let mut result = html.to_string();
    let mut script_counter = 0;

    // Match all script tags
    let script_re = Regex::new(r#"(?is)<script([^>]*)>(.*?)</script>"#).unwrap();

    let mut replacements: Vec<(String, String)> = Vec::new();

    for cap in script_re.captures_iter(html) {
        let full_match = cap.get(0).unwrap().as_str();
        let attrs = cap.get(1).map_or("", |m| m.as_str());
        let content = cap.get(2).map_or("", |m| m.as_str()).trim();

        // Skip external scripts (have src attribute)
        if attrs.contains("src=") || attrs.contains("src =") {
            continue;
        }

        // Skip empty scripts, JSON, or already encrypted
        if content.is_empty()
            || attrs.contains("application/json")
            || attrs.contains("data-e")
        {
            continue;
        }

        let script_id = format!("{}_{}", file_id, script_counter);
        let script_key = derive_script_key(master_key, &script_id);
        let encrypted = encrypt(content.as_bytes(), &script_key);

        let replacement = format!(r#"<script data-e="{}" data-i="{}"></script>"#, encrypted, script_id);
        replacements.push((full_match.to_string(), replacement));
        script_counter += 1;
    }

    for (old, new) in replacements {
        result = result.replacen(&old, &new, 1);
    }

    // Inject loader before </head> or at start of <body>
    let loader = generate_loader(key_server);
    let loader_tag = format!("<script>{}</script>", loader);

    if result.contains("</head>") {
        result = result.replacen("</head>", &format!("{}</head>", loader_tag), 1);
    } else if result.contains("<body") {
        let body_re = Regex::new(r#"(?i)<body[^>]*>"#).unwrap();
        if let Some(m) = body_re.find(&result) {
            let pos = m.end();
            result.insert_str(pos, &loader_tag);
        }
    } else {
        result = format!("{}{}", loader_tag, result);
    }

    result
}

fn process_js_file(content: &str, master_key: &[u8; 32], file_id: &str) -> (String, String) {
    let script_key = derive_script_key(master_key, file_id);
    let encrypted = encrypt(content.as_bytes(), &script_key);
    (encrypted, file_id.to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path, master_key: &[u8; 32], key_server: &str) -> std::io::Result<(usize, usize)> {
    let mut html_count = 0;
    let mut js_count = 0;

    for entry in WalkDir::new(src).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        let relative = path.strip_prefix(src).unwrap();
        let dest_path = dst.join(relative);

        if path.is_dir() {
            fs::create_dir_all(&dest_path)?;
        } else if let Some(ext) = path.extension() {
            let ext = ext.to_string_lossy().to_lowercase();

            if ext == "html" || ext == "htm" {
                let content = fs::read_to_string(path)?;
                let file_id = relative.to_string_lossy().replace(['/', '\\', '.'], "_");
                let processed = process_html(&content, master_key, &file_id, key_server);
                fs::write(&dest_path, processed)?;
                html_count += 1;
                println!("  ✓ {}", relative.display());
            } else if ext == "js" {
                // Encrypt standalone JS files
                let content = fs::read_to_string(path)?;
                let file_id = relative.to_string_lossy().replace(['/', '\\', '.'], "_");
                let (encrypted, id) = process_js_file(&content, master_key, &file_id);

                // Write as JSON with encrypted content
                let js_wrapper = format!(
                    r#"{{"e":"{}","i":"{}"}}"#,
                    encrypted, id
                );
                let mut dest_with_json = dest_path.clone();
                dest_with_json.set_extension("js.enc");
                fs::write(&dest_with_json, js_wrapper)?;
                js_count += 1;
                println!("  ✓ {} → {}.enc", relative.display(), relative.display());
            } else {
                // Copy other files as-is
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(path, &dest_path)?;
            }
        }
    }

    Ok((html_count, js_count))
}

fn main() {
    let args = Args::parse();

    let input = Path::new(&args.input);
    let output = Path::new(&args.output);

    if !input.exists() {
        eprintln!("Error: Input directory not found: {}", args.input);
        std::process::exit(1);
    }

    // Clean output directory
    if output.exists() {
        fs::remove_dir_all(output).unwrap();
    }
    fs::create_dir_all(output).unwrap();

    let master_key = generate_key();

    println!("🔐 JS Encryptor (Rust)\n");
    println!("Processing files...\n");

    match copy_dir_recursive(input, output, &master_key, &args.key_server) {
        Ok((html_count, js_count)) => {
            // Write master key
            let key_hex = hex::encode(master_key);
            fs::write(output.join("master-key.txt"), &key_hex).unwrap();

            println!("\n✅ Encryption complete!");
            println!("   HTML files: {}", html_count);
            println!("   JS files: {}", js_count);
            println!("   Output: {}", args.output);
            println!("   Key server: {}", args.key_server);
            println!("   Master key: {}", key_hex);
            println!("\nRun the key server with:");
            println!("   js-encrypt-server --key {}", key_hex);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    }
}
