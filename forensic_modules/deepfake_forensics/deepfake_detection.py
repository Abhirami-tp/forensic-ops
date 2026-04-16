"""
Deepfake image detection module with extended forensic evidence analysis.

FIXES APPLIED:
  1. preprocess_image() uses EfficientNet's preprocess_input (not /255)
  2. _extract_deepfake_score() correctly maps output → deepfake probability
     (Fake=0, Real=1 alphabetical → raw output = P(Real), deepfake = 1 - output)
  3. Grad-CAM: uint8 cast before cv2.resize (fixes resize.cpp:4086 crash)
  4. [NEW] Face quality scoring — rejects side profiles / tiny crops
  5. [NEW] Confidence threshold — "Inconclusive" label when model is unsure
  6. [NEW] MPO / Live Photo format warning in metadata forensics
  7. [NEW] Retraining notes for false-positive reduction (see RETRAINING NOTE comments)

RETRAINING NOTE:
  To reduce false positives on real photos, supplement your training dataset with:
  - Side-profile and angled face photos (not just frontal)
  - Dark skin tones in outdoor/harsh lighting
  - iPhone Live Photo / MPO format images (iPhone computational photography)
  - Portrait-mode photos (HDR skin smoothing mimics synthetic artifacts)
  Suggested sources: FFHQ-wild, CelebA-HQ with diverse lighting/angles,
  plus a curated set of real iPhone photos for the "Real" class.
"""
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import cv2
import numpy as np
import tensorflow as tf
from tensorflow.keras.models import load_model
from tensorflow.keras.applications.efficientnet import preprocess_input  # ✅ FIX 1

from forensic_modules.image_forensics.jpeg_analysis import JPEGAnalyzer
from forensic_modules.image_forensics.metadata_extractor import MetadataExtractor
from forensic_modules.image_forensics.noise_analysis import NoiseAnalyzer


# ── Confidence threshold ──────────────────────────────────────────────────────
# If deepfake_prob is between LOW and HIGH, the result is "Inconclusive".
# This prevents overconfident false positives like the iPhone MPO case.
CONFIDENCE_LOW  = 0.15   # below → Authentic  (lowered from 0.20 to catch weakly-detected AI images)
CONFIDENCE_HIGH = 0.80   # above → Deepfake   (lowered from 0.85 to flag confident AI detections sooner)
#                 between → Inconclusive

# Minimum face size as a fraction of the image area to be considered usable.
MIN_FACE_AREA_RATIO = 0.005   # face must cover at least 0.5% of the image

# Formats known to trigger false positives due to computational photography.
COMPUTATIONAL_PHOTO_FORMATS = {"mpo", "heic", "heif"}


class DeepfakeDetector:
    """Run deepfake inference and supporting forensic indicators."""

    def __init__(self, file_path: str, model_path: str = None, output_meaning: str = "fake"):
        self.file_path = file_path
        self.model_path = model_path
        self.output_meaning = str(output_meaning or "fake").strip().lower()
        self.model = None
        self.model_load_error = None
        self.model_version = os.path.basename(model_path) if model_path else "unknown"

    # ── Model loading ─────────────────────────────────────────────────────────

    def load_model(self) -> bool:
        """Load deepfake model from disk."""
        if self.model is not None:
            return True
        if not self.model_path or not os.path.exists(self.model_path):
            self.model_load_error = f"Model path not found: {self.model_path}"
            return False
        try:
            self.model = load_model(self.model_path, compile=False)
            self.model_load_error = None
            return True
        except Exception as exc:
            if "quantization_config" not in str(exc):
                self.model_load_error = str(exc)
                return False
            try:
                dense_cls = tf.keras.layers.Dense
                original_dense_init = dense_cls.__init__

                def patched_dense_init(self, *args, **kwargs):
                    kwargs.pop("quantization_config", None)
                    return original_dense_init(self, *args, **kwargs)

                dense_cls.__init__ = patched_dense_init
                try:
                    self.model = load_model(self.model_path, compile=False)
                finally:
                    dense_cls.__init__ = original_dense_init
                self.model_load_error = None
                return True
            except Exception as compat_exc:
                self.model_load_error = str(compat_exc)
                return False

    def _resolve_external_python(self) -> Optional[str]:
        """Return a Python interpreter that can load the saved deepfake model."""
        module_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates = [
            os.path.join(module_root, "venv", "Scripts", "python.exe"),
            os.path.join(module_root, ".venv", "Scripts", "python.exe"),
            sys.executable,
        ]
        for candidate in candidates:
            if candidate and os.path.exists(candidate):
                return candidate
        return None

    def _run_external_inference(self) -> Dict[str, object]:
        """Run model inference in the project venv when local deserialization fails."""
        python_executable = self._resolve_external_python()
        if not python_executable:
            return {"error": "No compatible Python interpreter found for external deepfake inference."}

        module_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        script_path = os.path.join(module_root, "scripts", "deepfake_external_infer.py")
        if not os.path.exists(script_path):
            return {"error": f"External inference script not found: {script_path}"}

        completed = subprocess.run(
            [python_executable, script_path, self.model_path or "", self.file_path],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        output = (completed.stdout or completed.stderr or "").strip()
        if not output:
            return {"error": "External inference returned no output."}

        last_line = output.splitlines()[-1]
        try:
            payload = json.loads(last_line)
        except json.JSONDecodeError:
            return {"error": f"External inference returned invalid JSON: {last_line}"}

        if completed.returncode != 0:
            payload.setdefault("error", f"External inference failed with exit code {completed.returncode}")
        return payload

    # ── Model introspection ───────────────────────────────────────────────────

    def _resolve_target_size(self) -> Tuple[int, int]:
        input_shape = self.model.input_shape
        if isinstance(input_shape, list):
            input_shape = input_shape[0]
        if not input_shape or len(input_shape) < 4:
            return (224, 224)
        height = input_shape[1] if input_shape[1] else 224
        width  = input_shape[2] if input_shape[2] else 224
        return (int(width), int(height))

    def _resolve_channels(self) -> int:
        input_shape = self.model.input_shape
        if isinstance(input_shape, list):
            input_shape = input_shape[0]
        if not input_shape or len(input_shape) < 4 or input_shape[3] is None:
            return 3
        return int(input_shape[3])

    def _box_iou(self, box_a: Tuple[int, int, int, int], box_b: Tuple[int, int, int, int]) -> float:
        """Compute intersection-over-union for `(x, y, w, h)` boxes."""
        ax1, ay1, aw, ah = box_a
        bx1, by1, bw, bh = box_b
        ax2, ay2 = ax1 + aw, ay1 + ah
        bx2, by2 = bx1 + bw, by1 + bh

        inter_x1 = max(ax1, bx1)
        inter_y1 = max(ay1, by1)
        inter_x2 = min(ax2, bx2)
        inter_y2 = min(ay2, by2)
        inter_w = max(0, inter_x2 - inter_x1)
        inter_h = max(0, inter_y2 - inter_y1)
        inter_area = inter_w * inter_h
        if inter_area <= 0:
            return 0.0

        area_a = max(aw, 0) * max(ah, 0)
        area_b = max(bw, 0) * max(bh, 0)
        union = area_a + area_b - inter_area
        return inter_area / union if union > 0 else 0.0

    def _non_max_suppress_candidates(self, candidates: List[Dict], iou_threshold: float = 0.35) -> List[Dict]:
        """Drop overlapping candidates while keeping the strongest detection."""
        kept: List[Dict] = []
        for candidate in sorted(candidates, key=lambda item: item.get("score", 0.0), reverse=True):
            if any(self._box_iou(candidate["box"], existing["box"]) >= iou_threshold for existing in kept):
                continue
            kept.append(candidate)
        return kept

    def _find_face_candidates(self, gray: np.ndarray) -> List[Dict]:
        """Collect frontal and profile detections and rank them conservatively."""
        height, width = gray.shape[:2]
        image_area = max(width * height, 1)
        center_x = width / 2.0
        center_y = height / 2.0
        cascade_specs = [
            ("frontal", "haarcascade_frontalface_default.xml", gray, False, 1.15, 6),
            ("frontal_alt", "haarcascade_frontalface_alt2.xml", gray, False, 1.12, 5),
            ("profile", "haarcascade_profileface.xml", gray, False, 1.12, 5),
            ("profile_flipped", "haarcascade_profileface.xml", cv2.flip(gray, 1), True, 1.12, 5),
        ]

        candidates: List[Dict] = []
        for detector_type, filename, source_gray, flipped, scale_factor, min_neighbors in cascade_specs:
            classifier = cv2.CascadeClassifier(cv2.data.haarcascades + filename)
            if classifier.empty():
                continue

            boxes = classifier.detectMultiScale(
                source_gray,
                scaleFactor=scale_factor,
                minNeighbors=min_neighbors,
                minSize=(50, 50),
            )
            for (x, y, w, h) in boxes:
                if flipped:
                    x = width - (x + w)

                area_ratio = (w * h) / image_area
                if area_ratio < MIN_FACE_AREA_RATIO:
                    continue

                candidate_center_x = x + (w / 2.0)
                candidate_center_y = y + (h / 2.0)
                center_distance = np.hypot(candidate_center_x - center_x, candidate_center_y - center_y)
                center_penalty = min(0.35, center_distance / max(width, height, 1) * 0.35)
                aspect = w / max(h, 1)
                aspect_penalty = 0.15 if aspect < 0.4 or aspect > 1.9 else 0.0
                type_bonus = 0.15 if detector_type.startswith("frontal") else 0.10
                score = min(1.0, area_ratio * 3.0 + type_bonus) - center_penalty - aspect_penalty

                candidates.append({
                    "box": (int(x), int(y), int(w), int(h)),
                    "detector_type": detector_type,
                    "score": round(float(score), 4),
                })

        return self._non_max_suppress_candidates(candidates)

    # ── Face quality scoring ──────────────────────────────────────────────────

    def _face_quality_score(self, face_bgr: np.ndarray, image_bgr: np.ndarray) -> Dict:
        """
        [NEW FIX 4] Score a face crop for analysis suitability.

        Checks:
          - Size relative to the full image (rejects tiny far-away faces)
          - Aspect ratio (very wide/tall boxes = side profile or detection error)
          - Sharpness via Laplacian variance (blurry = low quality)

        Returns a dict with 'score' (0-1) and 'warnings' list.
        If score < 0.5, the detector falls back to the full image instead,
        preventing the model from judging a tiny or angled side-profile.
        """
        warnings = []
        score = 1.0

        img_area   = image_bgr.shape[0] * image_bgr.shape[1]
        face_area  = face_bgr.shape[0]  * face_bgr.shape[1]
        area_ratio = face_area / max(img_area, 1)

        if area_ratio < MIN_FACE_AREA_RATIO:
            warnings.append(
                f"Face crop is very small ({area_ratio*100:.2f}% of image) — "
                "may be a distant or partially visible face"
            )
            score -= 0.4

        h, w   = face_bgr.shape[:2]
        aspect = w / max(h, 1)
        if aspect < 0.55 or aspect > 1.8:
            warnings.append(
                f"Unusual face aspect ratio ({aspect:.2f}) — possible side profile or detection error"
            )
            score -= 0.3

        gray      = cv2.cvtColor(face_bgr, cv2.COLOR_BGR2GRAY)
        sharpness = cv2.Laplacian(gray, cv2.CV_64F).var()
        if sharpness < 50:
            warnings.append(f"Low sharpness score ({sharpness:.1f}) — blurry or occluded face")
            score -= 0.2

        return {
            "quality_score": round(max(0.0, score), 2),
            "area_ratio":    round(area_ratio, 4),
            "sharpness":     round(sharpness, 1),
            "warnings":      warnings,
        }

    # ── Face detection ────────────────────────────────────────────────────────

    def _detect_faces(self, image_bgr: np.ndarray, base_name: str) -> Dict:
        """Detect faces, keep only the best candidate, and save previews."""
        gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY)
        candidates = self._find_face_candidates(gray)

        output_dir = os.path.join("static", "deepfake")
        os.makedirs(output_dir, exist_ok=True)

        annotated = image_bgr.copy()
        face_quality = None
        used_bbox = None
        fallback_reason = None
        detector_used = None
        face_boxes: List[Dict] = []

        if candidates:
            best_candidate = max(candidates, key=lambda item: item.get("score", 0.0))
            x, y, w, h = best_candidate["box"]
            face_crop = image_bgr[y:y + h, x:x + w]
            used_bbox = {"x": int(x), "y": int(y), "w": int(w), "h": int(h)}
            detector_used = best_candidate.get("detector_type")

            face_quality = self._face_quality_score(face_crop, image_bgr)
            if face_quality["quality_score"] < 0.5:
                fallback_reason = (
                    f"Face crop quality too low (score={face_quality['quality_score']}); "
                    "using full image for analysis. "
                    + " | ".join(face_quality["warnings"])
                )
                face_crop = image_bgr
                used_bbox = None
            else:
                face_boxes = [used_bbox]
                cv2.rectangle(
                    annotated,
                    (used_bbox["x"], used_bbox["y"]),
                    (used_bbox["x"] + used_bbox["w"], used_bbox["y"] + used_bbox["h"]),
                    (0, 60, 255),
                    2,
                )
        else:
            face_crop = image_bgr
            fallback_reason = "No face detected - using full image"

        annotated_name = f"{base_name}_faces.png"
        cv2.imwrite(os.path.join(output_dir, annotated_name), annotated)

        crop_name = f"{base_name}_face_crop.png"
        cv2.imwrite(os.path.join(output_dir, crop_name), face_crop)

        return {
            "total_faces_detected": int(len(face_boxes)),
            "candidate_faces_detected": int(len(candidates)),
            "face_boxes": face_boxes,
            "face_detection_image_url": f"/static/deepfake/{annotated_name}",
            "analysis_face_crop_url": f"/static/deepfake/{crop_name}",
            "analysis_face_bbox": used_bbox,
            "face_detector_used": detector_used,
            "analysis_target": (
                "largest_face" if used_bbox else
                "full_image_no_face_detected" if not len(candidates) else
                "full_image_low_quality_crop"
            ),
            "face_quality": face_quality,
            "fallback_reason": fallback_reason,
            "face_crop_bgr": face_crop,
        }

    # ── Preprocessing ─────────────────────────────────────────────────────────

    def preprocess_image(self, source_bgr: np.ndarray) -> np.ndarray:
        """
        ✅ FIX 1: Use EfficientNet's preprocess_input() instead of /255.
        Training used preprocess_input which scales pixels to [-1, 1].
        Using /255 (giving [0, 1]) caused the model to output ~0.5 for everything.
        """
        target_size = self._resolve_target_size()
        channels    = self._resolve_channels()
        resized     = cv2.resize(source_bgr, target_size)

        if channels == 1:
            processed = cv2.cvtColor(resized, cv2.COLOR_BGR2GRAY)
            processed = processed.astype(np.float32) / 255.0
            processed = np.expand_dims(processed, axis=-1)
        else:
            rgb       = cv2.cvtColor(resized, cv2.COLOR_BGR2RGB)
            processed = preprocess_input(rgb.astype(np.float32))  # ✅ [-1, 1]

        return np.expand_dims(processed, axis=0)

    # ── Score extraction ──────────────────────────────────────────────────────

    def _extract_deepfake_score(self, prediction: np.ndarray) -> Dict[str, object]:
        """
        Map model output to deepfake probability.
        For single-output models:
        - output_meaning='real' => output is P(Real), deepfake_prob = 1 - output
        - output_meaning='fake' => output is P(Fake), deepfake_prob = output
        """
        pred = np.asarray(prediction, dtype=np.float32).reshape(-1)
        if pred.size == 0:
            return {
                "deepfake_probability": 0.0,
                "raw_model_output": 0.0,
                "resolved_output_meaning": "unknown",
                "resolution_method": "empty_prediction",
            }
        if pred.size == 1:
            raw_score = float(pred[0])
            raw_score = max(0.0, min(1.0, raw_score))
            if self.output_meaning == "fake":
                return {
                    "deepfake_probability": raw_score,
                    "raw_model_output": raw_score,
                    "resolved_output_meaning": "fake",
                    "resolution_method": "configured",
                }
            if self.output_meaning == "real":
                return {
                    "deepfake_probability": 1.0 - raw_score,
                    "raw_model_output": raw_score,
                    "resolved_output_meaning": "real",
                    "resolution_method": "configured",
                }
            return {
                "deepfake_probability": raw_score,
                "raw_model_output": raw_score,
                "resolved_output_meaning": "auto",
                "resolution_method": "pending_auto_resolution",
            }
        if pred.size == 2:
            # Alphabetical class ordering: Fake=idx0, Real=idx1
            # pred[0] = P(Fake), pred[1] = P(Real). deepfake_prob = P(Fake).
            fake_prob = max(0.0, min(1.0, float(pred[0])))
            return {
                "deepfake_probability": fake_prob,
                "raw_model_output": float(pred[0]),
                "resolved_output_meaning": "fake",
                "resolution_method": "multi_class_output_pred0",
            }
        max_prob = max(0.0, min(1.0, float(np.max(pred))))
        return {
            "deepfake_probability": max_prob,
            "raw_model_output": max_prob,
            "resolved_output_meaning": "max_class_probability",
            "resolution_method": "multi_class_output",
        }

    def _resolve_auto_output_meaning(
        self,
        score_info: Dict[str, object],
        noise: Dict,
        compression: Dict,
        metadata: Dict,
        faces: Dict,
    ) -> Dict[str, object]:
        """Resolve a single-output model's label direction using supporting evidence."""
        if score_info.get("resolved_output_meaning") != "auto":
            return score_info

        raw_score = float(score_info.get("raw_model_output", 0.0))
        fake_prob_if_fake = raw_score
        fake_prob_if_real = 1.0 - raw_score

        noise_score = max(0.0, min(1.0, float(noise.get("noise_consistency_score", 0.0))))
        compression_penalty = 1.0 - max(0.0, min(1.0, float(compression.get("compression_quality_score", 1.0))))
        metadata_flag = 1.0 if metadata.get("editing_software_flag") else 0.0
        prior = min(1.0, noise_score * 0.45 + compression_penalty * 0.35 + metadata_flag * 0.20)

        if metadata.get("computational_photo_warning"):
            prior *= 0.75
        if faces.get("analysis_target") != "largest_face":
            prior *= 0.75

        dist_fake = abs(fake_prob_if_fake - prior)
        dist_real = abs(fake_prob_if_real - prior)
        if dist_fake <= dist_real:
            score_info["deepfake_probability"] = fake_prob_if_fake
            score_info["resolved_output_meaning"] = "fake"
        else:
            score_info["deepfake_probability"] = fake_prob_if_real
            score_info["resolved_output_meaning"] = "real"

        score_info["resolution_method"] = "evidence_guided_auto"
        score_info["evidence_prior"] = round(prior, 4)
        score_info["orientation_margin"] = round(abs(dist_fake - dist_real), 4)
        return score_info

    # ── Confidence threshold ──────────────────────────────────────────────────

    def _apply_threshold(self, deepfake_prob: float) -> Tuple[str, str]:
        """
        [NEW FIX 5] Three-way classification with confidence thresholds.
        Scores in (CONFIDENCE_LOW, CONFIDENCE_HIGH) → "Inconclusive".
        """
        if deepfake_prob >= CONFIDENCE_HIGH:
            return "Deepfake", "High likelihood of AI-generated/manipulated facial content."
        elif deepfake_prob <= CONFIDENCE_LOW:
            return "Authentic", "Image appears authentic according to deepfake model."
        else:
            return (
                "Inconclusive",
                (
                    f"Model confidence is insufficient for a reliable determination "
                    f"(deepfake probability: {deepfake_prob:.2f}, inconclusive range: "
                    f"{CONFIDENCE_LOW}–{CONFIDENCE_HIGH}). "
                    "Manual review by a qualified examiner is strongly recommended. "
                    "Possible causes: unusual face angle, harsh lighting, smartphone "
                    "computational photography (HDR/Portrait mode), or image format "
                    "not well-represented in training data."
                ),
            )

    # ── Grad-CAM ──────────────────────────────────────────────────────────────

    def _get_last_conv_layer_name(self) -> Optional[str]:
        if self.model is None:
            return None
        conv_types = (tf.keras.layers.Conv2D, tf.keras.layers.DepthwiseConv2D)
        for layer in reversed(self.model.layers):
            if isinstance(layer, conv_types):
                return layer.name
            shape = getattr(getattr(layer, "output", None), "shape", None)
            if getattr(shape, "rank", None) == 4:
                return layer.name
        return None

    def _generate_gradcam(self, processed_image: np.ndarray, source_bgr: np.ndarray, base_name: str) -> Dict:
        """
        ✅ FIX 3: Cast heatmap to uint8 BEFORE cv2.resize.
        Passing float32 to cv2.resize caused the resize.cpp:4086 crash.
        """
        layer_name = self._get_last_conv_layer_name()
        if not layer_name:
            return {"gradcam_available": False, "gradcam_error": "No convolution layer found"}

        try:
            output = self.model.output
            if isinstance(output, (list, tuple)):
                output = output[0]

            grad_model = tf.keras.models.Model(
                inputs=self.model.inputs,
                outputs=[self.model.get_layer(layer_name).output, output],
            )

            with tf.GradientTape() as tape:
                conv_out, preds = grad_model(processed_image)
                if isinstance(preds, (list, tuple)):
                    preds = preds[0]
                if len(preds.shape) == 2 and preds.shape[-1] == 1:
                    class_channel = preds[:, 0]
                else:
                    class_idx     = tf.argmax(preds[0])
                    class_channel = preds[:, class_idx]

            grads   = tape.gradient(class_channel, conv_out)
            pooled  = tf.reduce_mean(grads, axis=(0, 1, 2))
            conv_np = conv_out[0].numpy()
            heatmap = np.sum(conv_np * pooled.numpy(), axis=-1)
            heatmap = np.maximum(heatmap, 0)
            max_val = np.max(heatmap)
            if max_val > 0:
                heatmap = heatmap / max_val

            h, w            = source_bgr.shape[:2]
            heatmap_uint8   = np.uint8(255 * heatmap)           # ✅ cast first
            heatmap_resized = cv2.resize(heatmap_uint8, (w, h)) # then resize
            color_map       = cv2.applyColorMap(heatmap_resized, cv2.COLORMAP_JET)
            overlay         = cv2.addWeighted(source_bgr, 0.55, color_map, 0.45, 0)

            output_dir   = os.path.join("static", "deepfake")
            os.makedirs(output_dir, exist_ok=True)
            heatmap_name = f"{base_name}_gradcam_heatmap.png"
            overlay_name = f"{base_name}_gradcam_overlay.png"
            cv2.imwrite(os.path.join(output_dir, heatmap_name), heatmap_resized)
            cv2.imwrite(os.path.join(output_dir, overlay_name), overlay)

            return {
                "gradcam_available":   True,
                "gradcam_layer":       layer_name,
                "gradcam_heatmap_url": f"/static/deepfake/{heatmap_name}",
                "gradcam_overlay_url": f"/static/deepfake/{overlay_name}",
            }
        except Exception as exc:
            return {"gradcam_available": False, "gradcam_error": str(exc)}

    # ── Metadata forensics ────────────────────────────────────────────────────

    def _extract_metadata_forensics(self) -> Dict:
        """
        [NEW FIX 6] Adds warning for MPO/HEIC/HEIF formats.
        iPhone computational photography produces smooth-skin and noise
        patterns that resemble synthetic images, causing false positives.
        """
        extractor = MetadataExtractor(self.file_path)
        all_meta  = extractor.extract_all()
        basic     = all_meta.get("basic_info", {})
        exif      = all_meta.get("exif_data", {})

        editing_software = "Unknown"
        if isinstance(exif, dict):
            editing_software = exif.get("Software", "Unknown")

        creation_date = "Unknown"
        if isinstance(exif, dict):
            creation_date = exif.get("DateTimeOriginal") or exif.get("DateTime") or "Unknown"

        camera_model = "Unknown"
        if isinstance(exif, dict):
            make  = exif.get("Make", "").strip()
            model = exif.get("Model", "").strip()
            camera_model = f"{make} {model}".strip() or "Unknown"

        suspicious_software = ["photoshop", "gimp", "lightroom", "snapseed", "canva"]
        software_flag = any(s in str(editing_software).lower() for s in suspicious_software)

        indicators = []
        if software_flag:
            indicators.append(f"Editing software detected: {editing_software}")

        # [NEW FIX 6] Computational photography format detection
        file_format = str(basic.get("format", "")).lower()
        computational_photo_warning = None
        if file_format in COMPUTATIONAL_PHOTO_FORMATS:
            computational_photo_warning = (
                f"File format '{file_format.upper()}' uses heavy computational photography "
                "(Apple Live Photo / HEIF). iPhone HDR, Smart HDR, and Portrait mode produce "
                "smooth-skin regions and noise patterns that can resemble synthetic image "
                "artifacts. Deepfake and noise scores may be elevated on authentic images "
                "from this format. Results should be interpreted with caution."
            )
            indicators.append(
                f"WARNING: {file_format.upper()} format — computational photography "
                "may cause false positives in deepfake and noise analysis"
            )

        return {
            "file_type":                   basic.get("format", "Unknown"),
            "resolution":                  basic.get("dimensions", "Unknown"),
            "creation_date":               creation_date,
            "camera_model":                camera_model,
            "editing_software":            editing_software,
            "editing_software_flag":       software_flag,
            "metadata_indicators":         indicators,
            "computational_photo_warning": computational_photo_warning,
            "raw_exif_available":          isinstance(exif, dict) and len(exif) > 0,
        }

    # ── Noise forensics ───────────────────────────────────────────────────────

    def _noise_forensics(self) -> Dict:
        analysis    = NoiseAnalyzer(self.file_path).run_complete_analysis()
        consistency = analysis.get("noise_consistency", {})
        cloning     = analysis.get("cloning_detection", {})
        score       = float(consistency.get("inconsistency_score", 0.0))
        synthetic   = list(consistency.get("indicators", []))
        if float(cloning.get("cloning_score", 0.0)) > 0.35:
            synthetic.append("High duplicate texture regions may indicate synthetic generation")
        return {
            "noise_consistency_score":      round(score, 2),
            "possible_synthetic_artifacts": synthetic,
            "noise_interpretation":         consistency.get("interpretation", "Noise analysis complete"),
            "cloning_score":                round(float(cloning.get("cloning_score", 0.0)), 2),
        }

    # ── Compression forensics ─────────────────────────────────────────────────

    def _compression_forensics(self) -> Dict:
        jpeg         = JPEGAnalyzer(self.file_path).run_complete_analysis()
        block        = jpeg.get("block_artifacts", {})
        dcomp        = jpeg.get("double_compression", {})
        block_ratio  = float(block.get("block_artifact_ratio", 1.0))
        double_score = float(dcomp.get("double_compression_score", 0.0))
        quality      = 1.0 - min(1.0, max(0.0, (block_ratio - 1.0) / 1.5 + double_score * 0.5))
        artifacts    = block_ratio > 1.15 or double_score > 0.35
        indicators   = []
        if artifacts:
            indicators.append("Compression artifact patterns exceed normal threshold")
        indicators.extend(dcomp.get("indicators", []) if isinstance(dcomp.get("indicators"), list) else [])
        return {
            "compression_quality_score":  round(max(0.0, min(1.0, quality)), 2),
            "artifact_presence":          bool(artifacts),
            "artifact_indicators":        indicators,
            "block_artifact_ratio":       round(block_ratio, 2),
            "double_compression_score":   round(double_score, 2),
            "compression_interpretation": block.get("interpretation", "Compression analysis complete"),
        }

    # ── GAN heuristic ─────────────────────────────────────────────────────────

    def _gan_artifact_score(self, deepfake_probability, noise_score, compression_quality_score, metadata_software_flag) -> Dict:
        s = (
            deepfake_probability * 0.55
            + noise_score * 0.20
            + (1.0 - compression_quality_score) * 0.15
            + (0.10 if metadata_software_flag else 0.0)
        )
        s = max(0.0, min(1.0, s))
        return {
            "gan_artifact_score": round(s, 2),
            "interpretation": "Possible AI-generated face detected" if s >= 0.6 else "No strong GAN artifact signal detected",
        }

    # ── Evidence metadata ─────────────────────────────────────────────────────

    def _build_evidence_info(self) -> Dict:
        basename = os.path.basename(self.file_path)
        stat     = os.stat(self.file_path)
        seed     = f"{basename}:{stat.st_size}:{int(stat.st_mtime)}"
        return {
            "evidence_id":        hashlib.sha1(seed.encode()).hexdigest()[:12].upper(),
            "case_id":            f"CASE-{datetime.now().strftime('%Y%m%d')}",
            "analysis_timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "model_version":      self.model_version,
        }

    # ── Forensic conclusion ───────────────────────────────────────────────────

    def _build_forensic_conclusion(
        self,
        label: str,
        deepfake_prob: float,
        gan_score: float,
        noise_score: float,
        metadata_flag: bool,
        face_quality_warnings: List[str],
        computational_photo_warning: Optional[str],
    ) -> str:
        parts = []

        if label == "Inconclusive":
            parts.append(
                "The deepfake model could not make a confident determination for this image. "
                f"Deepfake probability ({deepfake_prob:.2f}) falls within the inconclusive range "
                f"({CONFIDENCE_LOW}–{CONFIDENCE_HIGH}). Manual verification is required."
            )
        elif label == "Deepfake":
            overall = deepfake_prob * 0.6 + gan_score * 0.25 + noise_score * 0.1 + (0.05 if metadata_flag else 0.0)
            if overall >= 0.6:
                parts.append(
                    "The analyzed image shows strong indicators of AI-generated facial manipulation. "
                    "Deepfake probability is high and corroborated by forensic artifact patterns."
                )
            else:
                parts.append(
                    "The analyzed image shows moderate indicators of AI-generated facial manipulation. "
                    "Further manual verification is recommended."
                )
        else:
            parts.append(
                "The analyzed image shows low indicators of AI-generated facial manipulation. "
                "Deepfake probability appears low."
            )

        if face_quality_warnings:
            parts.append(
                "Note — Face crop quality issues detected: "
                + "; ".join(face_quality_warnings)
                + ". The full image was used as the analysis region, which may affect accuracy."
            )

        if computational_photo_warning:
            parts.append(computational_photo_warning)

        return " ".join(parts)

    def _build_deepfake_verdict(self, label: str, deepfake_prob: float) -> Dict:
        """Build a human-readable deepfake verdict for UI and reports."""
        if label == "Deepfake":
            if deepfake_prob >= 0.85:
                return {
                    "verdict": "AI-Created Likely",
                    "severity": "high",
                    "summary": "The deepfake model indicates a high-confidence AI-generated or facially manipulated image."
                }
            return {
                "verdict": "Deepfake Detected",
                "severity": "high",
                "summary": "The deepfake model indicates likely AI-generated or manipulated facial content."
            }
        if label == "Inconclusive":
            return {
                "verdict": "Manual Review Needed",
                "severity": "medium",
                "summary": "The deepfake model found suspicious signals but not enough confidence for a definitive AI-created finding."
            }
        return {
            "verdict": "No Strong Deepfake Signal",
            "severity": "low",
            "summary": "The deepfake model did not find strong evidence of AI-generated facial content."
        }

    def _build_input_suitability_warning(self, faces: Dict) -> Optional[str]:
        """Return a warning when the image is not suitable for reliable facial deepfake analysis."""
        analysis_target = faces.get("analysis_target")
        if analysis_target == "full_image_no_face_detected":
            return "No clear frontal face was detected. A face-deepfake model is not reliable on the full image alone."
        if analysis_target == "full_image_low_quality_crop":
            return "A face was found, but the crop quality was too low for reliable deepfake assessment."
        return None

    # ── Main entry point ──────────────────────────────────────────────────────

    def run_analysis(self) -> Dict:
        """Run complete deepfake forensic analysis."""
        evidence_info = self._build_evidence_info()

        try:
            image_bgr = cv2.imread(self.file_path)
            if image_bgr is None:
                raise ValueError("Unable to load image")

            base_name       = os.path.splitext(os.path.basename(self.file_path))[0]
            faces           = self._detect_faces(image_bgr, base_name)
            analysis_region = faces["face_crop_bgr"]
            metadata    = self._extract_metadata_forensics()
            noise       = self._noise_forensics()
            compression = self._compression_forensics()
            model_loaded = self.load_model()
            used_external_inference = False

            if model_loaded:
                processed = self.preprocess_image(analysis_region)
                prediction = self.model.predict(processed, verbose=0)
                xai = self._generate_gradcam(processed, analysis_region, base_name)
                model_status = "Loaded deepfake Keras model"
            else:
                external_result = self._run_external_inference()
                external_error = external_result.get("error")
                if external_error:
                    return {
                        "model_status": f"Deepfake model unavailable: {self.model_load_error}",
                        "model_path": self.model_path, "prediction_label": "Unknown",
                        "deepfake_probability": 0.0, "authentic_probability": 1.0, "confidence": 0.0,
                        "interpretation": "Deepfake model could not be loaded. Manual review is required.",
                        "face_detection": {
                            "total_faces_detected": faces.get("total_faces_detected", 0),
                            "candidate_faces_detected": faces.get("candidate_faces_detected", 0),
                            "face_boxes": faces.get("face_boxes", []),
                            "analysis_target": faces.get("analysis_target", "not_available"),
                            "fallback_reason": faces.get("fallback_reason"),
                        },
                        "explainability": {"gradcam_available": False, "gradcam_error": "Model not loaded"},
                        "metadata_analysis": metadata,
                        "noise_analysis": noise,
                        "compression_analysis": compression,
                        "gan_artifact_analysis": {"gan_artifact_score": 0.0, "interpretation": "Unavailable"},
                        "evidence_info": evidence_info,
                        "verdict": "Manual Review Needed",
                        "verdict_severity": "medium",
                        "verdict_summary": f"Deepfake model could not be loaded automatically. {external_error}",
                        "forensic_conclusion": "Deepfake analysis could not be completed because the model failed to load in both the local runtime and the project venv.",
                    }

                prediction = [float(external_result.get("raw_model_output", 0.0))]
                xai = {"gradcam_available": False, "gradcam_error": "Grad-CAM unavailable for external inference fallback"}
                model_status = "Loaded deepfake model via external venv fallback"
                used_external_inference = True

            score_info  = self._extract_deepfake_score(prediction)
            score_info  = self._resolve_auto_output_meaning(
                score_info=score_info,
                noise=noise,
                compression=compression,
                metadata=metadata,
                faces=faces,
            )
            score = float(score_info.get("deepfake_probability", 0.0))
            # ── Diagnostic log (visible in Flask server console) ─────────────
            print(
                f"[DeepfakeDetector] raw_output={score_info.get('raw_model_output', '?'):.4f} "
                f"output_meaning={score_info.get('resolved_output_meaning', '?')} "
                f"deepfake_prob={score:.4f} method={score_info.get('resolution_method', '?')}"
            )
            # ────────────────────────────────────────────────────────────────
            label, interpretation = self._apply_threshold(score)

            gan         = self._gan_artifact_score(
                deepfake_probability      = score,
                noise_score               = float(noise.get("noise_consistency_score", 0.0)),
                compression_quality_score = float(compression.get("compression_quality_score", 0.0)),
                metadata_software_flag    = bool(metadata.get("editing_software_flag", False)),
            )

            fq_warnings = (faces.get("face_quality") or {}).get("warnings", [])
            cp_warning  = metadata.get("computational_photo_warning")
            suitability_warning = self._build_input_suitability_warning(faces)

            if suitability_warning:
                label = "Inconclusive"
                interpretation = suitability_warning + " Manual review is required."

            verdict_info = self._build_deepfake_verdict(label, score)
            conclusion  = self._build_forensic_conclusion(
                label=label, deepfake_prob=score,
                gan_score=float(gan.get("gan_artifact_score", 0.0)),
                noise_score=float(noise.get("noise_consistency_score", 0.0)),
                metadata_flag=bool(metadata.get("editing_software_flag", False)),
                face_quality_warnings=fq_warnings,
                computational_photo_warning=cp_warning,
            )

            faces.pop("face_crop_bgr", None)
            return {
                "model_status":          model_status,
                "model_path":            self.model_path,
                "output_meaning":        self.output_meaning,
                "resolved_output_meaning": score_info.get("resolved_output_meaning", self.output_meaning),
                "output_resolution_method": score_info.get("resolution_method"),
                "used_external_inference": used_external_inference,
                "raw_model_output":      round(float(score_info.get("raw_model_output", 0.0)), 4),
                "evidence_prior":        round(float(score_info.get("evidence_prior", 0.0)), 4) if "evidence_prior" in score_info else None,
                "orientation_margin":    round(float(score_info.get("orientation_margin", 0.0)), 4) if "orientation_margin" in score_info else None,
                "prediction_label":      label,
                "verdict":               verdict_info["verdict"],
                "verdict_severity":      verdict_info["severity"],
                "verdict_summary":       verdict_info["summary"],
                "deepfake_probability":  round(score, 4),
                "authentic_probability": round(1.0 - score, 4),
                "confidence":            round(max(score, 1.0 - score), 4),
                "interpretation":        interpretation,
                "face_detection":        faces,
                "explainability":        xai,
                "metadata_analysis":     metadata,
                "noise_analysis":        noise,
                "compression_analysis":  compression,
                "gan_artifact_analysis": gan,
                "input_suitability_warning": suitability_warning,
                "evidence_info":         evidence_info,
                "forensic_conclusion":   conclusion,
            }

        except Exception as exc:
            return {
                "model_status": f"Deepfake inference failed: {exc}",
                "model_path": self.model_path, "prediction_label": "Unknown",
                "output_meaning": self.output_meaning,
                "deepfake_probability": 0.0, "authentic_probability": 1.0, "confidence": 0.0,
                "interpretation": "Deepfake analysis failed during inference.",
                "face_detection": {"total_faces_detected": 0, "face_boxes": []},
                "explainability": {"gradcam_available": False, "gradcam_error": str(exc)},
                "metadata_analysis": self._extract_metadata_forensics(),
                "noise_analysis": self._noise_forensics(),
                "compression_analysis": self._compression_forensics(),
                "gan_artifact_analysis": {"gan_artifact_score": 0.0, "interpretation": "Unavailable"},
                "evidence_info": evidence_info,
                "forensic_conclusion": "The forensic pipeline encountered an error during deepfake analysis.",
            }
