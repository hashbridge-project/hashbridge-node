// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::accounting::stats::metrics::PoolMetrics;

impl PoolMetrics {
    pub fn get_exposition(&self) -> String {
        let mut output = String::new();

        output.push_str("# HELP start_time_seconds Pool start time in Unix timestamp\n");
        output.push_str("# TYPE start_time_seconds gauge\n");
        output.push_str(&format!("start_time_seconds {}\n", self.start_time));
        output.push('\n');

        output.push_str(
            "# HELP work_since_last_block Confirmed sharechain pool difficulty since the last bitcoin block was found\n",
        );
        output.push_str("# TYPE work_since_last_block gauge\n");
        output.push_str(&format!(
            "work_since_last_block {}\n",
            self.work_since_last_block
        ));
        output.push('\n');

        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_exposition_format() {
        let metrics = PoolMetrics {
            start_time: 1234567890,
            ..Default::default()
        };

        let exposition = metrics.get_exposition();

        assert!(exposition.contains("# HELP start_time_seconds"));
        assert!(exposition.contains("# TYPE start_time_seconds gauge"));
        assert!(exposition.contains("start_time_seconds 1234567890"));
    }

    #[test]
    fn test_effort_exposition() {
        let metrics = PoolMetrics {
            work_since_last_block: 12345.0,
            ..Default::default()
        };

        let exposition = metrics.get_exposition();

        assert!(exposition.contains("# TYPE work_since_last_block gauge"));
        assert!(exposition.contains("work_since_last_block 12345"));
    }
}
