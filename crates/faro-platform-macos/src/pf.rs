//! The encrypted-DNS firewall on a Mac: a `pf` anchor (BLOCKING.md §8.3,
//! spike K4).
//!
//! * **Its own anchor.** The rules are loaded into `com.apple/faro`, which
//!   the stock `/etc/pf.conf` already evaluates (`anchor "com.apple/*"`),
//!   so `pf.conf` is never edited and nothing else's rules are touched.
//! * **Its own enable token.** `pfctl -E` enables `pf` and returns a token;
//!   `pfctl -X <token>` gives it back. `pf` stays on while anyone holds a
//!   token, so Faro never turns `pf` off under the macOS firewall or another
//!   program, and they never turn it off under Faro. The token is the
//!   [`FirewallState`] the service keeps, so a restart after a crash gives
//!   the old one back.
//! * **The rules**: drop TCP and UDP from this computer to ports 443 and
//!   853 of the given addresses, labelled `faro-doh`. The drops are counted
//!   from `pfctl -v -s rules` (the `Packets:` of each rule).
//!
//! Every `pfctl` call goes through a [`Runner`], so the tests check what
//! would be run. Nothing here has been run on a real Mac yet (spike K4).

use crate::command::{Runner, SystemRunner};
use faro_platform::dns::{DnsError, DohFirewall, FirewallState};
use std::net::IpAddr;
use std::sync::Arc;

/// The anchor Faro's rules live in.
pub const ANCHOR: &str = "com.apple/faro";
/// The rules' label.
pub const LABEL: &str = "faro-doh";
const PFCTL: &str = "/sbin/pfctl";

/// The rules for `addrs` and `ports`, as `pfctl -f -` reads them.
pub fn rules(addrs: &[IpAddr], ports: &[u16]) -> String {
    let addrs: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    format!(
        "# Faro: encrypted DNS to the well-known resolvers is dropped, so browsers\n\
         # fall back to system DNS (docs/BLOCKING.md 8.3). Removed when Faro is.\n\
         table <faro_doh> const {{ {} }}\n\
         block drop out quick proto {{ tcp udp }} from any to <faro_doh> port {{ {} }} label \"{LABEL}\"\n",
        addrs.join(" "),
        ports.join(" "),
    )
}

/// The token in `pfctl -E`'s output (`Token : 1234567890`, on stderr).
pub fn parse_token(output: &str) -> Option<String> {
    output.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim().eq_ignore_ascii_case("token")
            && !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.to_owned())
    })
}

/// Whether `pfctl -s info` says `pf` is on.
pub fn parse_enabled(info: &str) -> bool {
    info.lines()
        .any(|l| l.trim_start().starts_with("Status: Enabled"))
}

/// The packets Faro's rules dropped, from `pfctl -a com.apple/faro -v -s
/// rules`, or `None` when no Faro rule is loaded.
pub fn parse_dropped(rules: &str) -> Option<u64> {
    let mut found = false;
    let mut total: u64 = 0;
    let mut in_ours = false;
    for line in rules.lines() {
        let t = line.trim();
        if t.starts_with("block") {
            in_ours = t.contains(LABEL);
            found |= in_ours;
            continue;
        }
        if in_ours && t.starts_with('[') {
            let mut words = t.split_whitespace();
            while let Some(w) = words.next() {
                if w == "Packets:" {
                    if let Some(n) = words.next().and_then(|n| n.parse::<u64>().ok()) {
                        total = total.saturating_add(n);
                    }
                }
            }
        }
    }
    found.then_some(total)
}

/// [`DohFirewall`] with `pf`.
#[derive(Clone)]
pub struct PfFirewall {
    runner: Arc<dyn Runner>,
}

impl Default for PfFirewall {
    fn default() -> Self {
        PfFirewall::new()
    }
}

impl PfFirewall {
    pub fn new() -> Self {
        PfFirewall::with_runner(Arc::new(SystemRunner))
    }

    pub fn with_runner(runner: Arc<dyn Runner>) -> Self {
        PfFirewall { runner }
    }

    fn pfctl(
        &self,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<crate::command::CmdOutput, DnsError> {
        let out = self
            .runner
            .run(PFCTL, args, stdin)
            .map_err(|e| DnsError::Os(format!("pfctl: {e}")))?;
        Ok(out)
    }
}

impl DohFirewall for PfFirewall {
    fn install(&self, addrs: &[IpAddr], ports: &[u16]) -> Result<FirewallState, DnsError> {
        let text = rules(addrs, ports);
        let out = self.pfctl(&["-a", ANCHOR, "-f", "-"], Some(text.as_bytes()))?;
        if !out.success {
            return Err(DnsError::Os(format!(
                "pfctl couldn't load the rules: {}",
                out.stderr.trim()
            )));
        }
        let out = self.pfctl(&["-E"], None)?;
        let token = parse_token(&out.stderr).or_else(|| parse_token(&out.stdout));
        match (out.success, token) {
            (true, Some(t)) => Ok(FirewallState(t)),
            _ => {
                // Without our own enable, the rules may never apply; take
                // them out again rather than leave them half done.
                let _ = self.pfctl(&["-a", ANCHOR, "-F", "all"], None);
                Err(DnsError::Os(format!(
                    "pfctl couldn't enable pf: {}",
                    out.stderr.trim()
                )))
            }
        }
    }

    fn remove(&self, state: Option<&FirewallState>) -> Result<(), DnsError> {
        let flush = self.pfctl(&["-a", ANCHOR, "-F", "all"], None)?;
        if let Some(t) = state.filter(|t| !t.0.is_empty()) {
            // A token from before a reboot is no longer known: nothing to
            // give back.
            let _ = self.pfctl(&["-X", &t.0], None)?;
        }
        if flush.success {
            Ok(())
        } else {
            Err(DnsError::Os(format!(
                "pfctl couldn't remove the rules: {}",
                flush.stderr.trim()
            )))
        }
    }

    fn dropped(&self) -> Result<Option<u64>, DnsError> {
        let info = self.pfctl(&["-s", "info"], None)?;
        if !info.success {
            return Err(DnsError::Os(format!(
                "pfctl -s info: {}",
                info.stderr.trim()
            )));
        }
        if !parse_enabled(&info.stdout) {
            return Ok(None);
        }
        let rules = self.pfctl(&["-a", ANCHOR, "-v", "-s", "rules"], None)?;
        if !rules.success {
            return Err(DnsError::Os(format!(
                "pfctl -s rules: {}",
                rules.stderr.trim()
            )));
        }
        Ok(parse_dropped(&rules.stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;
    use crate::command::CmdOutput;
    use faro_platform::dns::DOH_PORTS;

    fn ips(v: &[&str]) -> Vec<IpAddr> {
        v.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn the_rules_name_every_address_and_port() {
        let r = rules(&ips(&["8.8.8.8", "2606:4700:4700::1111"]), &DOH_PORTS);
        assert!(r.contains("table <faro_doh> const { 8.8.8.8 2606:4700:4700::1111 }"));
        assert!(r.contains(
            "block drop out quick proto { tcp udp } from any to <faro_doh> port { 443 853 } label \"faro-doh\""
        ));
        // Every resolver the iPhone routes into its tunnel.
        let all = rules(faro_dnsfilter_addrs(), &DOH_PORTS);
        assert!(all.lines().count() >= 4);
    }

    fn faro_dnsfilter_addrs() -> &'static [IpAddr] {
        // The service passes `faro_dnsfilter::RESOLVER_ADDRS`; this crate
        // doesn't depend on it, so a stand-in.
        static A: std::sync::OnceLock<Vec<IpAddr>> = std::sync::OnceLock::new();
        A.get_or_init(|| ips(&["1.1.1.1", "8.8.8.8", "9.9.9.9"]))
    }

    #[test]
    fn tokens_status_and_counters_parse() {
        assert_eq!(
            parse_token("pf enabled\nToken : 12345678901\n").as_deref(),
            Some("12345678901")
        );
        assert_eq!(
            parse_token("No ALTQ support in kernel\nToken : 42"),
            Some("42".into())
        );
        assert_eq!(parse_token("pf enabled\n"), None);
        assert_eq!(parse_token("Token : abc"), None);
        assert!(parse_enabled(
            "Status: Enabled for 0 days 00:01:02           Debug: Urgent\n"
        ));
        assert!(!parse_enabled("Status: Disabled for 0 days\n"));
        let rules = "\
block drop out quick proto tcp from any to <faro_doh> port = https label \"faro-doh\"
  [ Evaluations: 120       Packets: 3         Bytes: 180         States: 0     ]
  [ Inserted: uid 0 pid 123 State Creations: 0     ]
block drop out quick proto udp from any to <faro_doh> port = 853 label \"faro-doh\"
  [ Evaluations: 7         Packets: 4         Bytes: 300         States: 0     ]
";
        assert_eq!(parse_dropped(rules), Some(7));
        assert_eq!(parse_dropped(""), None);
        assert_eq!(
            parse_dropped("block drop out all\n  [ Evaluations: 1 Packets: 9 ]\n"),
            None
        );
    }

    #[test]
    fn install_loads_the_anchor_then_takes_a_token() {
        let runner = Arc::new(FakeRunner::new(|_, args, _| CmdOutput {
            success: true,
            stdout: String::new(),
            stderr: if args == ["-E"] {
                "pf enabled\nToken : 987654\n".into()
            } else {
                String::new()
            },
        }));
        let fw = PfFirewall::with_runner(runner.clone());
        let state = fw.install(&ips(&["8.8.8.8"]), &DOH_PORTS).unwrap();
        assert_eq!(state, FirewallState("987654".into()));
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "/sbin/pfctl");
        assert_eq!(calls[0].1, ["-a", "com.apple/faro", "-f", "-"]);
        assert!(calls[0].2.as_deref().unwrap().contains("8.8.8.8"));
        assert_eq!(calls[1].1, ["-E"]);
        // Never the main ruleset, never pf off.
        for (_, args, _) in &calls {
            assert!(!args.iter().any(|a| a == "-d" || a == "/etc/pf.conf"));
        }
    }

    #[test]
    fn install_without_a_token_takes_the_rules_out() {
        let runner = Arc::new(FakeRunner::new(|_, args, _| CmdOutput {
            success: args != ["-E"],
            ..Default::default()
        }));
        let fw = PfFirewall::with_runner(runner.clone());
        assert!(fw.install(&ips(&["8.8.8.8"]), &DOH_PORTS).is_err());
        assert_eq!(runner.calls()[2].1, ["-a", "com.apple/faro", "-F", "all"]);
    }

    #[test]
    fn remove_flushes_the_anchor_and_gives_the_token_back() {
        let runner = Arc::new(FakeRunner::ok());
        let fw = PfFirewall::with_runner(runner.clone());
        fw.remove(Some(&FirewallState("55".into()))).unwrap();
        fw.remove(None).unwrap();
        let calls: Vec<Vec<String>> = runner.calls().into_iter().map(|c| c.1).collect();
        assert_eq!(
            calls,
            vec![
                vec!["-a", "com.apple/faro", "-F", "all"],
                vec!["-X", "55"],
                vec!["-a", "com.apple/faro", "-F", "all"],
            ]
        );
    }

    #[test]
    fn dropped_is_none_when_pf_is_off_or_the_rules_are_gone() {
        let off = Arc::new(FakeRunner::new(|_, _, _| CmdOutput {
            success: true,
            stdout: "Status: Disabled for 0 days 00:00:01\n".into(),
            ..Default::default()
        }));
        assert_eq!(PfFirewall::with_runner(off).dropped().unwrap(), None);
        let on = Arc::new(FakeRunner::new(|_, args, _| CmdOutput {
            success: true,
            stdout: if args == ["-s", "info"] {
                "Status: Enabled for 0 days 00:00:01\n".into()
            } else {
                "block drop out quick proto tcp from any to <faro_doh> port = 853 label \"faro-doh\"\n  [ Evaluations: 1 Packets: 2 Bytes: 3 States: 0 ]\n".into()
            },
            ..Default::default()
        }));
        assert_eq!(PfFirewall::with_runner(on).dropped().unwrap(), Some(2));
    }
}
