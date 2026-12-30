//! Local, CPU-only AI-generated-image detection.
//!
//! An ONNX model is embedded in the binary (`assets/ai-detector.onnx`) so
//! `madany --ai` works out of the box. Users can still override it with
//! `--ai-model <path>` or `$MADANY_AI_MODEL`. Contract (v1):
//! - Input: float32 NCHW tensor `[1, 3, H, W]` at the model's declared
//!   spatial size (224x224 when the model is dynamic), RGB normalized with
//!   ImageNet mean/std: mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225].
//! - Output: `[1, 2]` logits/probabilities where index 1 is "AI-generated"
//!   (index 0 is "real"), or `[1, 1]` logit/probability for AI-generated.
//!
//! Without the `ai` Cargo feature this module is a stub that errors with
//! build instructions, keeping the default binary free of inference code.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Result of classifying one image. Serialized additively in JSON reports;
/// absent (null) unless `--ai` was requested and inference ran.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDetection {
    /// Probability that the image is AI-generated, in [0.0, 1.0].
    pub probability_ai: f64,
    /// "ai_generated" when probability_ai >= threshold, else "likely_real".
    pub label: String,
    /// Threshold that was applied to derive `label`.
    pub threshold: f64,
}

impl AiDetection {
    // Used by the `ai` engine and by tests; allow dead_code in default builds.
    #[allow(dead_code)]
    pub fn new(probability_ai: f64, threshold: f64) -> Self {
        let probability_ai = probability_ai.clamp(0.0, 1.0);
        Self {
            label: if probability_ai >= threshold {
                "ai_generated".to_string()
            } else {
                "likely_real".to_string()
            },
            probability_ai,
            threshold,
        }
    }

    pub fn is_ai_generated(&self) -> bool {
        self.label == "ai_generated"
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Default model location when `--ai` is given without `--ai-model`:
/// `$MADANY_AI_MODEL`, else `./ai-detector.onnx`.
pub fn default_model_path() -> PathBuf {
    if let Ok(p) = std::env::var("MADANY_AI_MODEL") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("ai-detector.onnx")
}

/// Maps raw model outputs to P(AI-generated).
///
/// Accepts `[p]` / `[logit]` (sigmoid applied) or `[x_real, x_ai]`
/// (treated as probabilities when both are in [0,1] and sum to ~1,
/// otherwise as logits via softmax). Any other length is an error.
#[allow(dead_code)]
pub fn probability_ai_from_outputs(outputs: &[f32]) -> Result<f64, BoxError> {
    match outputs.len() {
        1 => Ok(sigmoid(outputs[0] as f64)),
        2 => {
            let (a, b) = (outputs[0] as f64, outputs[1] as f64);
            if !a.is_finite() || !b.is_finite() {
                return Err(crate::ai::err("model output contains non-finite values"));
            }
            let looks_like_probs =
                (0.0..=1.0).contains(&a) && (0.0..=1.0).contains(&b) && (a + b - 1.0).abs() < 0.01;
            if looks_like_probs {
                Ok(b.clamp(0.0, 1.0))
            } else {
                // softmax with max-subtraction for stability
                let m = a.max(b);
                let (ea, eb) = ((a - m).exp(), (b - m).exp());
                Ok(eb / (ea + eb))
            }
        }
        n => Err(crate::ai::err(&format!(
            "unsupported model output size {n}: expected 1 or 2 values (see --ai-model contract)"
        ))),
    }
}

#[allow(dead_code)]
fn sigmoid(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let e = x.exp();
        e / (1.0 + e)
    }
}

pub fn err(msg: &str) -> BoxError {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        msg.to_string(),
    ))
}

// ──────────────────────────────────────────────────────────────────────────────
// No-`ai`-feature stub
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(not(feature = "ai"))]
pub struct AiEngine {
    _private: (),
}

#[cfg(not(feature = "ai"))]
impl AiEngine {
    pub fn load(_model_path: &Path) -> Result<Self, BoxError> {
        Err(not_compiled_err())
    }

    /// Loads the default model. Without the `ai` feature there is no
    /// embedded model, so this always reports the build instruction.
    pub fn load_default() -> Result<Self, BoxError> {
        Err(not_compiled_err())
    }
}

#[cfg(not(feature = "ai"))]
fn not_compiled_err() -> BoxError {
    err("AI support is not compiled in: rebuild with `cargo build --features ai`")
}

// ──────────────────────────────────────────────────────────────────────────────
// Real engine (tract, CPU only)
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(feature = "ai")]
pub struct AiEngine {
    runnable: std::sync::Arc<tract_onnx::tract_core::model::typed::TypedRunnableModel>,
    input_height: usize,
    input_width: usize,
}

#[cfg(feature = "ai")]
const EMBEDDED_MODEL: &[u8] = include_bytes!("../assets/ai-detector.onnx");
#[cfg(feature = "ai")]
const COLOR_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
#[cfg(feature = "ai")]
const COLOR_STD: [f32; 3] = [0.229, 0.224, 0.225];
#[cfg(feature = "ai")]
const DEFAULT_INPUT_SIZE: usize = 224;

#[cfg(feature = "ai")]
impl AiEngine {
    /// Loads and validates an explicit ONNX model once. Any problem is a
    /// hard error so the caller can fail fast before processing files.
    pub fn load(model_path: &Path) -> Result<Self, BoxError> {
        use tract_onnx::prelude::*;

        if !model_path.exists() {
            return Err(err(&format!(
                "AI model file not found: {} (pass --ai-model <path> or set MADANY_AI_MODEL)",
                model_path.display()
            )));
        }
        let model = tract_onnx::onnx().model_for_path(model_path).map_err(|e| {
            err(&format!(
                "failed to load ONNX model {}: {e}",
                model_path.display()
            ))
        })?;
        Self::from_model(model)
    }

    /// Loads the default model: `$MADANY_AI_MODEL` if set, else an
    /// `ai-detector.onnx` in the working directory or next to the
    /// executable when present, else the model embedded in the binary.
    pub fn load_default() -> Result<Self, BoxError> {
        use tract_onnx::prelude::*;

        if let Ok(p) = std::env::var("MADANY_AI_MODEL") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                return Self::load(Path::new(trimmed));
            }
        }
        let cwd_model = PathBuf::from("ai-detector.onnx");
        if cwd_model.exists() {
            return Self::load(&cwd_model);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let beside_exe = dir.join("ai-detector.onnx");
                if beside_exe.exists() {
                    return Self::load(&beside_exe);
                }
            }
        }
        let mut cursor = std::io::Cursor::new(EMBEDDED_MODEL);
        let model = tract_onnx::onnx()
            .model_for_read(&mut cursor)
            .map_err(|e| err(&format!("failed to load built-in ONNX model: {e}")))?;
        Self::from_model(model)
    }

    /// Validates the input contract and prepares a parsed model for inference.
    fn from_model(model: tract_onnx::prelude::InferenceModel) -> Result<Self, BoxError> {
        use tract_onnx::prelude::*;

        // Input contract: [N, 3, H, W]; fall back to 224 for dynamic dims.
        let input_shape = model.input_fact(0)?.shape.clone();
        let concrete_owned = input_shape.as_concrete_finite().ok().flatten();
        let concrete = concrete_owned.as_deref();
        let (input_height, input_width) = match concrete {
            Some(shape) if shape.len() == 4 => (shape[2], shape[3]),
            _ => (DEFAULT_INPUT_SIZE, DEFAULT_INPUT_SIZE),
        };
        if let Some(shape) = concrete {
            if shape.len() != 4 || shape[1] != 3 {
                return Err(err(&format!(
                    "unsupported AI model input shape {shape:?}: expected [1, 3, H, W]"
                )));
            }
        }

        let runnable = model
            .into_optimized()
            .map_err(|e| err(&format!("failed to optimize ONNX model: {e}")))?
            .into_runnable()
            .map_err(|e| err(&format!("failed to prepare ONNX model: {e}")))?;

        Ok(Self {
            runnable,
            input_height,
            input_width,
        })
    }

    /// Runs inference on one decoded image.
    pub fn classify(
        &self,
        image: &image::DynamicImage,
        threshold: f64,
    ) -> Result<AiDetection, BoxError> {
        use tract_onnx::prelude::*;

        let (w, h) = (self.input_width, self.input_height);
        let resized = image.resize_exact(w as u32, h as u32, image::imageops::FilterType::Triangle);
        let rgb = resized.to_rgb8();

        let plane = w * h;
        let mut data = vec![0.0f32; 3 * plane];
        for channel in 0..3 {
            for i in 0..plane {
                let px = rgb.as_raw()[i * 3 + channel] as f32 / 255.0;
                data[channel * plane + i] = (px - COLOR_MEAN[channel]) / COLOR_STD[channel];
            }
        }
        let input = Tensor::from_shape(&[1, 3, h, w], &data)
            .map_err(|e| err(&format!("failed to build AI input tensor: {e}")))?;

        let outputs = self
            .runnable
            .run(tvec!(input.into_tvalue()))
            .map_err(|e| err(&format!("AI inference failed: {e}")))?;
        let first = outputs
            .first()
            .ok_or_else(|| err("AI model produced no output"))?;
        let float_tensor = first
            .cast_to::<f32>()
            .map_err(|e| err(&format!("AI model output is not float-convertible: {e}")))?;
        let values: Vec<f32> = float_tensor
            .view()
            .as_slice::<f32>()
            .map_err(|e| err(&format!("AI model output is not float32: {e}")))?
            .to_vec();

        // Batch of 1: a [1, 2] or [1, 1] output flattens to 2 or 1 values.
        let probability = probability_ai_from_outputs(&values)?;
        Ok(AiDetection::new(probability, threshold))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_output_uses_sigmoid() {
        assert!((probability_ai_from_outputs(&[0.0]).unwrap() - 0.5).abs() < 1e-9);
        assert!(probability_ai_from_outputs(&[10.0]).unwrap() > 0.99);
        assert!(probability_ai_from_outputs(&[-10.0]).unwrap() < 0.01);
    }

    #[test]
    fn two_output_probabilities_pass_through() {
        assert!((probability_ai_from_outputs(&[0.25, 0.75]).unwrap() - 0.75).abs() < 1e-9);
    }

    #[test]
    fn two_output_logits_use_softmax() {
        // logits [0, 2] -> p = e^2 / (1 + e^2) ~= 0.8808
        let p = probability_ai_from_outputs(&[0.0, 2.0]).unwrap();
        assert!((p - 0.8808).abs() < 1e-3, "got {p}");
    }

    #[test]
    fn bad_output_sizes_error() {
        assert!(probability_ai_from_outputs(&[]).is_err());
        assert!(probability_ai_from_outputs(&[0.1, 0.2, 0.7]).is_err());
        assert!(probability_ai_from_outputs(&[f32::NAN, 0.5]).is_err());
    }

    #[test]
    fn label_follows_threshold() {
        assert!(AiDetection::new(0.9, 0.5).is_ai_generated());
        assert!(!AiDetection::new(0.4, 0.5).is_ai_generated());
        assert!(!AiDetection::new(0.5, 0.8).is_ai_generated());
    }

    #[test]
    fn missing_model_is_an_error() {
        assert!(AiEngine::load(Path::new("/nonexistent/model.onnx")).is_err());
    }
}
