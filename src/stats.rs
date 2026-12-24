use crate::util::round2;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct RttStats {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    /// 相邻成功样本差值的平均值（毫秒）；只有一个成功样本时为 null
    pub jitter_ms: Option<f64>,
}

pub fn rtt_stats(samples_ms: &[f64]) -> Option<RttStats> {
    if samples_ms.is_empty() {
        return None;
    }
    let min = samples_ms.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = samples_ms.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let avg = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;
    let jitter = if samples_ms.len() >= 2 {
        let sum: f64 = samples_ms
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .sum();
        Some(round2(sum / (samples_ms.len() - 1) as f64))
    } else {
        None
    };
    Some(RttStats {
        min_ms: round2(min),
        avg_ms: round2(avg),
        max_ms: round2(max),
        jitter_ms: jitter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_has_no_stats() {
        assert!(rtt_stats(&[]).is_none());
    }

    #[test]
    fn single_sample_has_no_jitter() {
        let s = rtt_stats(&[12.345]).unwrap();
        assert_eq!(s.min_ms, 12.35);
        assert_eq!(s.avg_ms, 12.35);
        assert_eq!(s.max_ms, 12.35);
        assert!(s.jitter_ms.is_none());
    }

    #[test]
    fn computes_jitter_as_mean_abs_delta() {
        let s = rtt_stats(&[10.0, 12.0, 11.0]).unwrap();
        assert_eq!(s.min_ms, 10.0);
        assert_eq!(s.avg_ms, 11.0);
        assert_eq!(s.max_ms, 12.0);
        assert_eq!(s.jitter_ms, Some(1.5));
    }
}
