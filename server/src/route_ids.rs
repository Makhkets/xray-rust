//! Compile vlessRoute selectors once. The Xray routing field is an unsigned
//! 16-bit value. Its ranges split the possible values into a small number
//! of equivalent views of the original ordered rule list.
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use xray_config::RoutingPortRange;
use xray_core_rs::server_adapter::RouteFilters;

const MAX_BOUNDARIES: usize = 129;

#[derive(Default)]
pub struct Builder {
    rules: Vec<(usize, Vec<RoutingPortRange>)>,
    cuts: BTreeSet<u16>,
}

impl Builder {
    pub fn extract(&mut self, index: usize, rule: &mut Value) -> Result<()> {
        let map = rule.as_object_mut().context("expected routing rule")?;
        let Some(value) = map.remove("vlessRoute") else {
            return Ok(());
        };
        let text = match value {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s,
            _ => bail!("expected a VLESS route number or list"),
        };
        let mut ranges = Vec::new();
        let number = |s: &str| s.trim().parse::<u16>().context("invalid VLESS route ID");
        for item in text.split(',') {
            let (low, high) = item.split_once('-').unwrap_or((item, item));
            let (low, high) = (number(low)?, number(high)?);
            ensure!(low <= high, "reversed VLESS route range");
            ranges.push(RoutingPortRange::new(low, high)?);
            self.cuts.insert(low);
            if let Some(after) = high.checked_add(1) {
                self.cuts.insert(after);
            }
        }
        self.cuts.insert(0);
        ensure!(
            self.cuts.len() <= MAX_BOUNDARIES,
            "too many VLESS route intervals"
        );
        self.rules.push((index, ranges));
        // A rule with only vlessRoute has no remaining matcher. The original
        // parser needs a condition, so supply the set of supported networks.
        map.entry("network")
            .or_insert_with(|| Value::String("tcp,udp".into()));
        Ok(())
    }

    pub fn finish(self) -> RouteFilters {
        self.cuts
            .into_iter()
            .map(|start| {
                let excluded = self
                    .rules
                    .iter()
                    .filter_map(|(id, ranges)| {
                        (!ranges.iter().any(|r| r.contains(start))).then_some(*id)
                    })
                    .collect();
                (start, excluded)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn ranges_partition_only_the_original_rule_ids() {
        let mut plan = Builder::default();
        plan.extract(1, &mut json!({"vlessRoute":"0-1,3-4","port":443}))
            .unwrap();
        let mut udp = json!({"vlessRoute":4,"network":"udp","localPort":"25"});
        plan.extract(3, &mut udp).unwrap();
        assert_eq!(udp, json!({"network":"udp","localPort":"25"}));
        plan.extract(7, &mut json!({"vlessRoute":65535})).unwrap();
        let filters = plan.finish();
        let excluded = |id| filters.range(..=id).next_back().unwrap().1.clone();
        assert_eq!(excluded(0), vec![3, 7]);
        assert_eq!(excluded(2), vec![1, 3, 7]);
        assert_eq!(excluded(4), vec![7]);
        assert_eq!(excluded(65535), vec![1, 3]);
        assert!(Builder::default().finish().is_empty());
    }
    #[test]
    fn reject_invalid_or_unbounded_filters() {
        for v in [
            json!(""),
            json!("0-65536"),
            json!("3-1"),
            json!([]),
            json!(-1),
            json!("x"),
        ] {
            assert!(Builder::default()
                .extract(1, &mut json!({"vlessRoute":v}))
                .is_err())
        }
        let mut plan = Builder::default();
        let labels = (0..200)
            .map(|i| (i * 2).to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(plan.extract(1, &mut json!({"vlessRoute":labels})).is_err());
    }
}
