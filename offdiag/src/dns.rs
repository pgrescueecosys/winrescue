//! À qui est ce serveur DNS ? Liste dans `dns.txt`.

use std::net::IpAddr;

/// Nom du service, d'après la liste.
pub(crate) fn owner(ip: &str) -> Option<&'static str> {
    // comparées comme adresses : une IPv6 s'écrit de plusieurs façons
    let ip: IpAddr = ip.trim().parse().ok()?;
    include_str!("dns.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(' '))
        .find(|(a, _)| a.parse::<IpAddr>().is_ok_and(|a| a == ip))
        .map(|x| x.1.trim())
}

/// Adresses d'une valeur du registre, séparées par des virgules, des espaces ou des points-virgules.
pub(crate) fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', ' ', ';']).filter(|x| !x.is_empty())
}

/// « 192.168.1.1 (réseau local), 8.8.8.8 (Google) »
pub(crate) fn named(s: &str) -> String {
    let one = |ip: &str| match owner(ip) {
        Some(n) => format!("{ip} = {n}"),
        None if crate::alert::private_ip(ip) => format!("{ip} = réseau local"),
        None => format!("{ip} = inconnu de la liste"),
    };
    split(s).map(one).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liste() {
        // chaque ligne est lisible, sans doublon
        let l: Vec<&str> = include_str!("dns.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        let mut ips: Vec<IpAddr> = l.iter().map(|l| l.split_once(' ').unwrap().0.parse().unwrap_or_else(|_| panic!("{l}"))).collect();
        ips.sort();
        ips.dedup();
        assert_eq!(ips.len(), l.len());
        assert_eq!(owner("2001:4860:4860:0:0:0:0:8888"), Some("Google"));
        assert_eq!(named("192.168.1.254 208.67.222.220"), "192.168.1.254 = réseau local, 208.67.222.220 = OpenDNS");
        assert_eq!(owner("85.255.112.1"), None);
    }
}
