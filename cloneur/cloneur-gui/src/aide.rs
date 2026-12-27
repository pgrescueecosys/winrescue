//! L'aide root : `cloneur serveur`, lancée une fois (par pkexec si on n'est pas root).
//! Les messages arrivent dans un canal ; chaque message réveille l'interface.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

use executor::proto::{Request, ServerMsg};

pub struct Aide {
    child: Child,
    stdin: ChildStdin,
    pub rx: Receiver<ServerMsg>,
}

fn est_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(1) == Some("0")))
        .unwrap_or(false)
}

/// Le binaire `cloneur` : variable CLONEUR_BIN, sinon à côté de l'interface, sinon
/// /usr/bin/cloneur (pkexec exige un chemin absolu).
fn binaire() -> PathBuf {
    if let Ok(p) = std::env::var("CLONEUR_BIN") {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("cloneur"))) {
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("/usr/bin/cloneur")
}

impl Aide {
    pub fn lancer(ctx: eframe::egui::Context) -> Result<Aide, String> {
        let bin = binaire();
        let mut cmd = if est_root() {
            Command::new(&bin)
        } else {
            let mut c = Command::new("pkexec");
            c.arg(&bin);
            c
        };
        cmd.arg("serveur").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        let mut child = cmd.spawn().map_err(|e| format!("impossible de lancer {} : {e}", bin.display()))?;
        let stdin = child.stdin.take().ok_or("pas d'entrée vers l'aide")?;
        let stdout = child.stdout.take().ok_or("pas de sortie de l'aide")?;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let msg = serde_json::from_str::<ServerMsg>(&line)
                    .unwrap_or_else(|e| ServerMsg::Error { message: format!("message illisible de l'aide : {e}") });
                if tx.send(msg).is_err() {
                    return;
                }
                ctx.request_repaint();
            }
            let _ = tx.send(ServerMsg::Error {
                message: "l'aide administrateur s'est arrêtée (droits refusés dans la fenêtre de mot de passe ?)".into(),
            });
            ctx.request_repaint();
        });
        Ok(Aide { child, stdin, rx })
    }

    pub fn envoyer(&mut self, r: &Request) {
        let _ = writeln!(self.stdin, "{}", serde_json::to_string(r).unwrap_or_default());
        let _ = self.stdin.flush();
    }
}

impl Drop for Aide {
    /// En quittant : l'aide annule proprement une copie en cours (carte sauvée,
    /// réglages du disque rétablis) avant de s'arrêter.
    fn drop(&mut self) {
        self.envoyer(&Request::Quit);
        let _ = self.child.wait();
    }
}
