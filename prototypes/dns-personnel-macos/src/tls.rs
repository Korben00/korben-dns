use crate::{atomic_write, capture, Paths, Result};
use std::fs;
use std::process::Command;

#[cfg(windows)]
fn issue_crl(paths: &Paths, tls: &std::path::Path, work: &std::path::Path) -> Result<()> {
    let database = work.join("index.txt");
    atomic_write(&database, b"")?;
    let index = database
        .to_str()
        .ok_or("Invalid CRL path")?
        .replace('\\', "/")
        .replace('$', "\\$");
    let config = format!("[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=\"{index}\"\ndefault_md=sha256\ncrl_extensions=extensions\n[extensions]\nauthorityKeyIdentifier=keyid:always\n");
    let config_path = work.join("crl.cnf");
    atomic_write(&config_path, config.as_bytes())?;
    let pem = work.join("crl.pem");
    let der = tls.join("issuer.crl");
    let openssl = crate::tool(paths, "openssl");
    capture(
        Command::new(&openssl)
            .args(["ca", "-gencrl", "-crldays", "366", "-config"])
            .arg(config_path)
            .arg("-cert")
            .arg(tls.join("ca.pem"))
            .arg("-keyfile")
            .arg(work.join("ca.key"))
            .arg("-out")
            .arg(&pem),
        paths,
        10,
    )?;
    capture(
        Command::new(&openssl)
            .args(["crl", "-in"])
            .arg(&pem)
            .args(["-outform", "DER", "-out"])
            .arg(der),
        paths,
        10,
    )?;
    capture(
        Command::new(openssl)
            .args(["verify", "-crl_check", "-CRLfile"])
            .arg(pem)
            .arg("-CAfile")
            .arg(tls.join("ca.pem"))
            .arg(tls.join("server.pem")),
        paths,
        10,
    )?;
    Ok(())
}

pub fn prepare(paths: &Paths) -> Result<()> {
    let tls = paths.state.join("tls");
    fs::create_dir_all(&tls).map_err(|e| e.to_string())?;
    crate::set_mode(&tls, 0o700)?;
    if tls.join("server.key").exists() || tls.join("ca.pem").exists() {
        return Err("Un certificat existe déjà ; il ne sera pas remplacé silencieusement.".into());
    }
    let work = tls.join("issuer");
    // A leftover issuer folder means an earlier issuance failed midway.
    if work.exists() && !destroy(&work) {
        return Err("Un ancien dossier d’émission ne peut pas être supprimé.".into());
    }
    fs::create_dir(&work).map_err(|e| e.to_string())?;
    crate::set_mode(&work, 0o700)?;
    let result = (|| {
        let id = capture(
            Command::new(crate::tool(paths, "openssl")).args(["rand", "-hex", "12"]),
            paths,
            5,
        )?;
        let ca_config = format!("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nCN=DNSPersonnel Local CA {}\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nnameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255,permitted;IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n", id.trim());
        atomic_write(&work.join("ca.cnf"), ca_config.as_bytes())?;
        atomic_write(&work.join("leaf.cnf"), b"[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=localhost\n[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")?;
        for key in [work.join("ca.key"), tls.join("server.key")] {
            capture(
                Command::new(crate::tool(paths, "openssl"))
                    .args([
                        "ecparam",
                        "-name",
                        "prime256v1",
                        "-genkey",
                        "-noout",
                        "-out",
                    ])
                    .arg(&key),
                paths,
                10,
            )?;
            crate::set_mode(&key, 0o600)?;
        }
        capture(
            Command::new(crate::tool(paths, "openssl"))
                .args(["req", "-new", "-x509", "-sha256", "-days", "3650", "-key"])
                .arg(work.join("ca.key"))
                .arg("-config")
                .arg(work.join("ca.cnf"))
                .arg("-out")
                .arg(tls.join("ca.pem")),
            paths,
            10,
        )?;
        capture(
            Command::new(crate::tool(paths, "openssl"))
                .args(["req", "-new", "-sha256", "-key"])
                .arg(tls.join("server.key"))
                .arg("-config")
                .arg(work.join("leaf.cnf"))
                .arg("-out")
                .arg(work.join("server.csr")),
            paths,
            10,
        )?;
        capture(
            Command::new(crate::tool(paths, "openssl"))
                .args(["x509", "-req", "-sha256", "-days", "365", "-in"])
                .arg(work.join("server.csr"))
                .arg("-CA")
                .arg(tls.join("ca.pem"))
                .arg("-CAkey")
                .arg(work.join("ca.key"))
                .args(["-CAcreateserial", "-extfile"])
                .arg(work.join("leaf.cnf"))
                .args(["-extensions", "server", "-out"])
                .arg(tls.join("server.pem")),
            paths,
            10,
        )?;
        #[cfg(windows)]
        issue_crl(paths, &tls, &work)?;
        let mut chain = fs::read(tls.join("server.pem")).map_err(|e| e.to_string())?;
        chain.extend(fs::read(tls.join("ca.pem")).map_err(|e| e.to_string())?);
        atomic_write(&tls.join("chain.pem"), &chain)?;
        capture(
            Command::new(crate::tool(paths, "openssl"))
                .args(["verify", "-CAfile"])
                .arg(tls.join("ca.pem"))
                .arg(tls.join("server.pem")),
            paths,
            10,
        )?;
        atomic_write(&tls.join("schema-version"), b"2\n")?;
        Ok(())
    })();
    // Only a single localhost server certificate is issued. Never retain the CA
    // signing key: neither the daemon nor the app can issue certificates later.
    let _ = fs::remove_file(tls.join("ca.srl"));
    let destroyed = destroy(&work);
    if !destroyed || result.is_err() {
        // A surviving key could sign more names inside the constraints: the
        // issued pair is abandoned so that nothing comes to trust this CA.
        for name in [
            "ca.pem",
            "server.pem",
            "server.key",
            "chain.pem",
            "issuer.crl",
            "schema-version",
        ] {
            let _ = fs::remove_file(tls.join(name));
        }
        if !destroyed {
            return Err("La clé de signature de la CA locale n’a pas pu être détruite.".into());
        }
    }
    result
}

/// Antivirus scanners briefly lock fresh key files on Windows.
fn destroy(work: &std::path::Path) -> bool {
    for _ in 0..10 {
        let _ = fs::remove_dir_all(work);
        if !work.exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    false
}

pub fn valid_for_week(paths: &Paths) -> bool {
    if fs::read(paths.state.join("tls/schema-version"))
        .ok()
        .as_deref()
        != Some(b"2\n")
    {
        return false;
    }
    let certificate_valid = capture(
        Command::new(crate::tool(paths, "openssl"))
            .args(["x509", "-noout", "-checkend", "604800", "-in"])
            .arg(paths.state.join("tls/server.pem")),
        paths,
        5,
    )
    .is_ok();
    if !certificate_valid {
        return false;
    }
    let cert_key = capture(
        Command::new(crate::tool(paths, "openssl"))
            .args(["x509", "-pubkey", "-noout", "-in"])
            .arg(paths.state.join("tls/server.pem")),
        paths,
        5,
    );
    let private_key = capture(
        Command::new(crate::tool(paths, "openssl"))
            .args(["pkey", "-pubout", "-in"])
            .arg(paths.state.join("tls/server.key")),
        paths,
        5,
    );
    matches!((cert_key, private_key), (Ok(a), Ok(b)) if a.trim() == b.trim())
}
