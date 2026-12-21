use serde::{Deserialize, Serialize};

pub type Check<T> = std::result::Result<T, String>;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub app: String,
    pub proto: String,
    pub port: String,
    #[serde(default)]
    pub paused: bool,
    pub dscp: u8,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub before: Option<Rule>,
    pub after: Option<Rule>,
}
impl Rule {
    pub fn new() -> Self {
        Self {
            paused: false,
            name: String::new(),
            app: String::new(),
            proto: "TCP".into(),
            port: "*".into(),
            dscp: 62,
        }
    }
    pub fn validate(&self) -> Check<()> {
        if self.name.trim() != self.name
            || self.name.is_empty()
            || self.name.encode_utf16().count() > 120
            || self.name.starts_with("**")
            || self
                .name
                .chars()
                .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
            || self.name == "."
            || self.name == ".."
        {
            return Err(tr!(
                "Enter a name of up to 120 characters without reserved file name characters.",
                "Укажите название до 120 символов без спецсимволов пути."
            )
            .into());
        }
        if self.app.trim() != self.app
            || self.app.len() <= 4
            || !self.app.to_ascii_lowercase().ends_with(".exe")
            || self.app.encode_utf16().count() > 255
            || self
                .app
                .chars()
                .any(|c| c.is_control() || r#"/*?"<>|"#.contains(c))
            || self.app.starts_with('\\')
            || self.app.contains("..\\")
        {
            return Err(tr!(
                "Choose an .exe file or enter a name such as steam.exe.",
                "Выберите файл .exe или введите имя, например steam.exe."
            )
            .into());
        }
        if !matches!(self.proto.as_str(), "TCP" | "UDP" | "*") {
            return Err(tr!("Select a protocol.", "Выберите протокол.").into());
        }
        if self.dscp > 63 {
            return Err(tr!(
                "DSCP must be between 0 and 63.",
                "Метка DSCP должна быть от 0 до 63."
            )
            .into());
        }
        self.range()?;
        Ok(())
    }
    pub fn range(&self) -> Check<(u16, u16)> {
        if self.port == "*" {
            return Ok((1, 65535));
        }
        let (a, b) = self
            .port
            .split_once(':')
            .or_else(|| self.port.split_once('-'))
            .unwrap_or((&self.port, &self.port));
        let number = |s: &str| {
            s.parse::<u16>()
                .ok()
                .filter(|x| *x != 0 && x.to_string() == s)
        };
        match (number(a), number(b)) {
            (Some(l), Some(r)) if l <= r => Ok((l, r)),
            _ => Err(tr!(
                "Enter a port from 1 to 65535, a range like 27015:27050, or * for all ports.",
                "Порт от 1 до 65535, диапазон 27015:27050 или * для всех портов."
            )
            .into()),
        }
    }
    pub fn protocol(&self) -> &str {
        if self.proto == "*" {
            "TCP + UDP"
        } else {
            &self.proto
        }
    }
    pub fn target(&self) -> &str {
        match self.dscp {
            62 => "DIRECT",
            63 => "PROXY",
            61 => "FORCE",
            _ => "DSCP",
        }
    }
    pub fn port_label(&self) -> String {
        if self.port == "*" {
            tr!("all ports", "все порты").into()
        } else {
            self.port.replace(':', "–")
        }
    }
}
impl Change {
    pub fn validate(&self, rules: &[Rule], locked: &[String]) -> Check<()> {
        if self.before.is_none() && self.after.is_none() {
            return Err(tr!("No changes.", "Нет изменений.").into());
        }
        if let Some(old) = &self.before {
            old.validate()?;
            if !rules.contains(old) {
                return Err(tr!(
                    "The rule changed or is outside local policy. Refresh the list.",
                    "Правило изменилось или не входит в локальную политику. Обновите список."
                )
                .into());
            }
        }
        if let Some(new) = &self.after {
            new.validate()?;
            if self.before.as_ref() == Some(new) {
                return Err(tr!("The rule has no changes.", "В правиле нет изменений.").into());
            }
            let name = new.name.to_lowercase();
            if locked.iter().any(|s| s.to_lowercase() == name) {
                return Err(tr!(
                    "A system policy already uses this name.",
                    "Это имя занято системной политикой."
                )
                .into());
            }
            let (a, b) = new.range()?;
            for item in rules {
                if Some(item) == self.before.as_ref() {
                    continue;
                }
                if item.name.to_lowercase() == name {
                    return Err(tr!(
                        "This name is already in use. Enter another name.",
                        "Имя уже используется. Укажите другое."
                    )
                    .into());
                }
                if new.paused || item.paused {
                    continue;
                }
                let (c, d) = item.range()?;
                if item.app.to_lowercase() == new.app.to_lowercase()
                    && (item.proto == new.proto || item.proto == "*" || new.proto == "*")
                    && a <= d
                    && c <= b
                {
                    return Err(tr_fmt!(
                        "The protocol and ports overlap with “{}”.",
                        "Протокол и порты пересекаются с правилом «{}».",
                        item.name
                    ));
                }
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> String {
        serde_json::to_vec(self)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    pub fn decode(s: &str) -> Option<Self> {
        if s.len() > 24000 || s.len() % 2 != 0 || !s.is_ascii() {
            return None;
        }
        let bytes = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        serde_json::from_slice(&bytes).ok()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn steam() -> Rule {
        Rule {
            name: "Steam Direct HTTPS".into(),
            app: "steam.exe".into(),
            port: "443".into(),
            ..Rule::new()
        }
    }
    #[test]
    fn port_validation() {
        for port in ["*", "443", "1:65535"] {
            assert!(
                Rule {
                    port: port.into(),
                    ..steam()
                }
                .validate()
                .is_ok()
            )
        }
        for port in ["0", "65536", "3:2", "1:", "1,2", "*:*", ""] {
            assert!(
                Rule {
                    port: port.into(),
                    ..steam()
                }
                .validate()
                .is_err()
            )
        }
    }
    #[test]
    fn protect_names() {
        for name in ["..", "**del.test", r"tmp\foo", "a/b", "", "test\0bad"] {
            assert!(
                Rule {
                    name: name.into(),
                    ..steam()
                }
                .validate()
                .is_err()
            )
        }
        assert!(
            Rule {
                dscp: 64,
                ..steam()
            }
            .validate()
            .is_err()
        );
        assert!(
            Rule {
                app: "*.exe".into(),
                ..steam()
            }
            .validate()
            .is_err()
        );
    }
    #[test]
    fn change_checks() {
        let old = steam();
        let rules = [old.clone()];
        let mut op = Change {
            before: None,
            after: Some(Rule {
                name: "Игра".into(),
                port: "400:450".into(),
                ..steam()
            }),
        };
        assert!(op.validate(&rules, &[]).is_err());
        op.after.as_mut().unwrap().proto = "UDP".into();
        assert!(op.validate(&rules, &[]).is_ok());
        assert!(op.validate(&rules, &["игра".into()]).is_err());
        op.before = Some(old);
        assert!(op.validate(&[], &[]).is_err());
        assert!(op.validate(&rules, &[]).is_ok());
        assert_eq!(Change::decode(&op.encode()).unwrap().after, op.after);
        op.after = None;
        assert!(op.validate(&rules, &[]).is_ok());
        assert!(op.validate(&[], &[]).is_err())
    }
}
