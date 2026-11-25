//! Deny rules (a guard against obvious accidents, not a security boundary: a determined
//! client can always rephrase a command) and the append-only audit log.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use regex_lite::Regex;
use serde_json::Value;

/// Start of a simple command: line start, after a separator, or after sudo/exec/nohup.
const CMD_START: &str = r"(^|[;&|(`]\s*|\$\(\s*|\b(sudo|exec|nohup|command)\s+)";

/// (name, pattern). Chosen to catch commands that destroy the machine or cut it off for
/// good: the agent does not restart by itself, so a reboot leaves the host unreachable.
fn default_rules() -> Vec<(String, String)> {
    let r = |name: &str, pat: String| (name.to_string(), pat);
    vec![
        r("rm-root", r"\brm\s[^;&|]*\s/\*?(\s|$|[;&|])".into()),
        r("power", format!(r"{CMD_START}(reboot|poweroff|halt|shutdown)\b")),
        r("power", r"\bsystemctl\s+(--?\S+\s+)*(reboot|poweroff|halt|kexec|soft-reboot)\b".into()),
        r("power", format!(r"{CMD_START}(init|telinit)\s+[06]\b")),
        r("power", r"/proc/sysrq-trigger".into()),
        r("disk-wipe", r"\bmkfs(\.\w+)?\b".into()),
        r("disk-wipe", r"\bwipefs\b".into()),
        r("disk-wipe", r"\bdd\b[^;&|]*\bof=/dev/(sd|hd|vd|xvd|nvme|mmcblk|md|dm-|mapper/)".into()),
        r("disk-wipe", r">\s*/dev/(sd|hd|vd|xvd|nvme|mmcblk|md|dm-)".into()),
        r("fork-bomb", r":\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:".into()),
        r("kill-agent", r"\b(pkill|killall)\b[^;&|]*minion".into()),
    ]
}

pub struct Deny {
    rules: Vec<(String, Regex)>,
}

impl Deny {
    pub fn new(defaults: bool, extra: &[String]) -> Result<Self> {
        let mut rules = Vec::new();
        if defaults {
            for (name, pat) in default_rules() {
                rules.push((name, Regex::new(&pat).expect("built-in rule compiles")));
            }
        }
        for pat in extra {
            let re = Regex::new(pat).with_context(|| format!("bad --deny pattern '{pat}'"))?;
            rules.push((format!("custom:{pat}"), re));
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Name of the first rule the command matches.
    pub fn check(&self, cmd: &str) -> Option<&str> {
        self.rules.iter().find(|(_, re)| re.is_match(cmd)).map(|(n, _)| n.as_str())
    }
}

pub struct Audit {
    file: Option<Mutex<File>>,
}

impl Audit {
    pub fn disabled() -> Self {
        Self { file: None }
    }

    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("opening audit log {}", path.display()))?;
        Ok(Self { file: Some(Mutex::new(f)) })
    }

    /// Append one JSON line; `ts` is added. Failures are logged, never fatal.
    pub fn log(&self, mut entry: Value) {
        let Some(f) = &self.file else { return };
        entry["ts"] = now_rfc3339().into();
        let mut line = entry.to_string();
        line.push('\n');
        if let Err(e) = f.lock().unwrap().write_all(line.as_bytes()) {
            tracing::error!("audit log write failed: {e}");
        }
    }
}

fn now_rfc3339() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_accidents() {
        let d = Deny::new(true, &[]).unwrap();
        for cmd in [
            "rm -rf /",
            "rm -rf / --no-preserve-root",
            "sudo rm -fr /*",
            "cd /tmp && rm -rf /",
            "reboot",
            "sudo reboot now",
            "apt upgrade -y && reboot",
            "shutdown -h now",
            "systemctl reboot",
            "systemctl --force poweroff",
            "init 0",
            "echo b > /proc/sysrq-trigger",
            "mkfs.ext4 /dev/sdb1",
            "wipefs -a /dev/sdb",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "cat img > /dev/nvme0n1",
            ":(){ :|:& };:",
            "pkill -f minion-agent",
            "killall minion-agent",
        ] {
            assert!(d.check(cmd).is_some(), "should block: {cmd}");
        }
    }

    #[test]
    fn allows_normal_work() {
        let d = Deny::new(true, &[]).unwrap();
        for cmd in [
            "rm -rf /tmp/build",
            "rm -rf ./dist /var/cache/apt/archives/*.deb",
            "grep -i shutdown /var/log/syslog",
            "journalctl -b -1 | grep reboot",
            "last reboot",
            "systemctl restart nginx",
            "systemctl status reboot.target",
            "dd if=/dev/sda of=/tmp/mbr.bin bs=512 count=1",
            "ls -l /dev/sda*",
            "ps aux | grep minion",
            "echo hi > /dev/null",
            "cat /etc/init.d/ssh",
        ] {
            assert_eq!(d.check(cmd), None, "should allow: {cmd}");
        }
    }

    #[test]
    fn custom_and_disabled() {
        let d = Deny::new(false, &[r"\bdocker\s+system\s+prune\b".into()]).unwrap();
        assert_eq!(d.len(), 1);
        assert!(d.check("reboot").is_none());
        assert!(d.check("docker system prune -af").is_some());
        assert!(Deny::new(false, &["(".into()]).is_err());
    }

    #[test]
    fn timestamp_shape() {
        let t = now_rfc3339();
        assert_eq!(t.len(), 24, "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z'));
    }
}
