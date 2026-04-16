"""
CNN-based image tampering detection module.
Uses a trained Keras model when available, with heuristic fallback.
"""
import os
from typing import Dict

import cv2
import numpy as np
from PIL import Image, ImageChops, ImageEnhance
from tensorflow.keras.models import load_model

class CNNTamperDetector:
    """CNN-based tampering detector with MobileNet-style preprocessing."""
    #storw and load image path
    def __init__(self, file_path: str, model_path: str = None, use_ela: bool = True, ela_quality: int = 90):
        self.file_path = file_path
        self.model_path = model_path
        self.use_ela = use_ela
        self.ela_quality = ela_quality
        self.image = cv2.imread(file_path)
        self.model = None
        self.model_load_error = None
        
    def load_model(self):
        """Load a trained Keras model from disk."""
        if self.model is not None:
            return True

        if self.model_path and os.path.exists(self.model_path):
            try:
                # compile=False avoids deserialization issues for inference-only use.
                self.model = load_model(self.model_path, compile=False)
                self.model_load_error = None
                return True
            except Exception as e:
                self.model_load_error = str(e)
                print(f"Error loading model: {e}")
                return False
        self.model_load_error = f"Model path not found: {self.model_path}"
        return False
    
    def _convert_to_ela_image(self) -> Image.Image:#edied area
        """Generate ELA image using the same method used during training."""
        original = Image.open(self.file_path).convert("RGB")
        temp_path = "temp_ela.jpg"
        original.save(temp_path, "JPEG", quality=self.ela_quality)
        compressed = Image.open(temp_path)

        diff = ImageChops.difference(original, compressed)
        extrema = diff.getextrema()
        max_diff = max(ex[1] for ex in extrema)
        scale = 255.0 / max_diff if max_diff != 0 else 1.0
        ela_image = ImageEnhance.Brightness(diff).enhance(scale)

        if os.path.exists(temp_path):
            os.remove(temp_path)
        return ela_image

    def preprocess_image(self, target_size=(224, 224)):
        """Preprocess input exactly like training: ELA (optional), resize, /255.0."""
        if self.image is None:
            raise ValueError("Unable to load image for CNN preprocessing.")

        if self.use_ela:
            pil_img = self._convert_to_ela_image().resize(target_size)
            image_array = np.array(pil_img).astype(np.float32)
        else:
            resized = cv2.resize(self.image, target_size)
            rgb_image = cv2.cvtColor(resized, cv2.COLOR_BGR2RGB)
            image_array = rgb_image.astype(np.float32)

        image_array = image_array / 255.0
        batch = np.expand_dims(image_array, axis=0)
        return batch

    def predict_tampering(self) -> Dict:
        """Predict tampering using loaded model; fallback to heuristics on failure."""
        if not self.load_model():
            fallback = self._heuristic_analysis()
            if self.model_load_error:
                fallback["model_status"] = f"Using heuristic analysis (CNN model unavailable): {self.model_load_error}"
            return fallback

        try:
            processed_image = self.preprocess_image()
            prediction = self.model.predict(processed_image, verbose=0)

            score = float(np.ravel(prediction)[0])
            score = max(0.0, min(1.0, score))
            label = "Tampered" if score >= 0.5 else "Authentic"

            result = {
                "model_status": "Loaded trained Keras model",
                "model_path": self.model_path,
                "prediction_label": label,
                "tampering_probability": round(score, 4),
                "authentic_probability": round(1.0 - score, 4),
                "confidence": round(max(score, 1.0 - score), 4),
                "interpretation": (
                    "High likelihood of tampering detected by MobileNet model"
                    if label == "Tampered"
                    else "Image appears authentic based on MobileNet model"
                )
            }
            return result
        except Exception as e:
            fallback = self._heuristic_analysis()
            fallback["model_status"] = f"Model inference failed, using heuristic analysis: {e}"
            return fallback
    
    def _heuristic_analysis(self) -> Dict:
        """
        Heuristic-based analysis when CNN model is not available
        Combines multiple traditional techniques
        """
        # Edge density analysis
        gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
        edges = cv2.Canny(gray, 100, 200)
        edge_density = np.sum(edges > 0) / edges.size
        #edited image may have differnt edge density,pased obect may have unnatuaral edges
        #highly compressed images loses edge densisty
        
        # Color distribution analysis
        color_hist = cv2.calcHist([self.image], [0, 1, 2], None, [8, 8, 8], [0, 256, 0, 256, 0, 256])
        color_uniformity = np.std(color_hist.flatten())
        
        # Texture analysis using Laplacian , smooth
        laplacian = cv2.Laplacian(gray, cv2.CV_64F)
        texture_variance = laplacian.var()
        #laplacain is a sec order dderivative that highlights edeited regions
        
        # Combine metrics for heuristic score(human readable)
        heuristic_score = 0
        indicators = []
        
        if edge_density > 0.15:
            heuristic_score += 0.2
            indicators.append("High edge density detected")
        
        if color_uniformity > 1000:
            heuristic_score += 0.3
            indicators.append("Unusual color distribution")
        
        if texture_variance < 100:
            heuristic_score += 0.2
            indicators.append("Low texture variance in regions")
        
        return {
            'model_status': 'Using heuristic analysis (CNN model not loaded)',
            'edge_density': round(float(edge_density), 4),
            'color_uniformity': round(float(color_uniformity), 2),
            'texture_variance': round(float(texture_variance), 2),
            'heuristic_tampering_score': round(min(heuristic_score, 1.0), 2),
            'indicators': indicators,
            'interpretation': self._interpret_heuristic(heuristic_score)
        }
    
    def _interpret_heuristic(self, score: float) -> str:
        """Interpret heuristic score"""
        if score < 0.3:
            return "Low likelihood of tampering based on heuristic analysis"
        elif score < 0.6:
            return "Moderate tampering indicators - further investigation recommended"
        else:
            return "High likelihood of tampering - multiple indicators present"
    
    def run_analysis(self) -> Dict:
        """Run complete CNN-based analysis"""
        return self.predict_tampering()
