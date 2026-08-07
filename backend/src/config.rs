use crate::error::{Error, Result};

pub const MODULUS_BITS: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    pub cluster_id: u8,
    pub members: u8,
    pub threshold: u8,
    pub dimensions: u8,
    pub epoch_seconds: u16,
    pub rekey_epochs: u32,
    pub max_quantized: u16,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            cluster_id: 1,
            members: 32,
            threshold: 22,
            dimensions: 4,
            epoch_seconds: 300,
            rekey_epochs: 1024,
            max_quantized: u16::MAX,
        }
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if !(16..=64).contains(&self.members) {
            return Err(Error::InvalidConfig("cluster size must be 16..=64"));
        }
        if self.threshold > self.members || 2 * u16::from(self.threshold) <= u16::from(self.members)
        {
            return Err(Error::InvalidConfig(
                "threshold must satisfy t <= n and 2t > n",
            ));
        }
        if !(1..=8).contains(&self.dimensions) {
            return Err(Error::InvalidConfig("dimensions must be 1..=8"));
        }
        if !(30..=900).contains(&self.epoch_seconds) {
            return Err(Error::InvalidConfig(
                "epoch duration must be 30..=900 seconds",
            ));
        }
        if self.rekey_epochs == 0 || self.rekey_epochs > u16::MAX as u32 {
            return Err(Error::InvalidConfig("rekey interval must be 1..=65535"));
        }
        let maximum_sum = u64::from(self.members) * u64::from(self.max_quantized);
        if maximum_sum >= (1_u64 << MODULUS_BITS) {
            return Err(Error::InvalidConfig("quantized aggregate can wrap modulus"));
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = self.cluster_id;
        out[1] = self.members;
        out[2] = self.threshold;
        out[3] = self.dimensions;
        out[4..6].copy_from_slice(&self.epoch_seconds.to_le_bytes());
        out[6..10].copy_from_slice(&self.rekey_epochs.to_le_bytes());
        out[10..12].copy_from_slice(&self.max_quantized.to_le_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != 12 {
            return Err(Error::InvalidFrame);
        }
        let config = Self {
            cluster_id: input[0],
            members: input[1],
            threshold: input[2],
            dimensions: input[3],
            epoch_seconds: u16::from_le_bytes(input[4..6].try_into().unwrap()),
            rekey_epochs: u32::from_le_bytes(input[6..10].try_into().unwrap()),
            max_quantized: u16::from_le_bytes(input[10..12].try_into().unwrap()),
        };
        config.validate()?;
        Ok(config)
    }

    /// Affine 16-bit quantisation from design section 8.4.
    pub fn quantize(&self, value: f64, minimum: f64, step: f64) -> Result<u16> {
        if !value.is_finite() || !minimum.is_finite() || !step.is_finite() || step <= 0.0 {
            return Err(Error::InvalidConfig("invalid quantization parameters"));
        }
        let scaled = ((value - minimum) / step).round();
        Ok(scaled.clamp(0.0, f64::from(self.max_quantized)) as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normative_profile_is_valid() {
        ClusterConfig::default().validate().unwrap();
    }

    #[test]
    fn privacy_threshold_is_enforced() {
        let config = ClusterConfig {
            threshold: 16,
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn quantization_clamps_untrusted_inputs() {
        let config = ClusterConfig::default();
        assert_eq!(config.quantize(-20.0, 0.0, 0.5).unwrap(), 0);
        assert_eq!(config.quantize(10.0, 0.0, 0.5).unwrap(), 20);
        assert_eq!(config.quantize(1.0e9, 0.0, 0.5).unwrap(), u16::MAX);
    }
}
