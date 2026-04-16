"""
Error Level Analysis (ELA) Module
Detects image tampering by analyzing JPEG compression artifacts
"""
from PIL import Image
import numpy as np
import cv2
from typing import Tuple, Dict
import os

class ELAAnalyzer:
    """Perform Error Level Analysis on images"""
    #stores compression quaity,scle=make differnce more visible
    def __init__(self, file_path: str, quality: int = 90, scale: int = 15):
        self.file_path = file_path
        self.quality = quality
        self.scale = scale
        self.image = Image.open(file_path)
    
    
      
    def perform_ela(self) -> Tuple[np.ndarray, str]:
        """
        Perform Error Level Analysis
        Returns: ELA image array and path to saved ELA image
        """
        # Convert to RGB if necessary
        if self.image.mode != 'RGB':
            rgb_image = self.image.convert('RGB')
        else:
            rgb_image = self.image
        
        # Save temporary compressed version
        temp_path = self.file_path + '.temp.jpg'
        rgb_image.save(temp_path, 'JPEG', quality=self.quality)
        
        # Reload compressed image
        compressed = Image.open(temp_path)
        
        # Calculate difference
        original_array = np.array(rgb_image).astype(int)
        compressed_array = np.array(compressed).astype(int)
        
        # Error level
        ela_array = np.abs(original_array - compressed_array)
        
        # Scale for visibility
        ela_array = (ela_array * self.scale).clip(0, 255).astype(np.uint8)
        
        # Save ELA result
        ela_output_path = self.file_path.replace(os.path.splitext(self.file_path)[1], '_ela.png')
        ela_image = Image.fromarray(ela_array)
        ela_image.save(ela_output_path)
        
        # Cleanup
        os.remove(temp_path)
        
        return ela_array, ela_output_path
    
    def analyze_ela_statistics(self, ela_array: np.ndarray) -> Dict:
        """
        Analyze ELA statistics to detect tampering indicators
        """
        # Convert to grayscale for analysis(0,1)
        gray_ela = cv2.cvtColor(ela_array, cv2.COLOR_RGB2GRAY)
        
        # Calculate statistics
        mean_error = np.mean(gray_ela)
        std_error = np.std(gray_ela)
        max_error = np.max(gray_ela)
        min_error = np.min(gray_ela)
        
        # Identify high error regions
        threshold = mean_error + 2 * std_error
        high_error_pixels = np.sum(gray_ela > threshold)
        total_pixels = gray_ela.size
        high_error_percentage = (high_error_pixels / total_pixels) * 100
        
        
        #calculate percentage of suspicious pixels
        # Tampering indicators
        tampering_score = 0
        indicators = []
        
        if std_error > 30:
            tampering_score += 0.3
            indicators.append("High variation in error levels detected")
        
        if high_error_percentage > 5:
            tampering_score += 0.3
            indicators.append(f"Significant high-error regions ({high_error_percentage:.2f}%)")
        
        if max_error > 150:
            tampering_score += 0.2
            indicators.append("Unusually high error levels in some regions")
        
        # Uniformity check
        uniformity = 1 - (std_error / (mean_error + 1))
        if uniformity < 0.5:
            tampering_score += 0.2
            indicators.append("Non-uniform error distribution")
        
        return {
            'mean_error_level': round(float(mean_error), 2),
            'std_error_level': round(float(std_error), 2),
            'max_error_level': int(max_error),
            'min_error_level': int(min_error),
            'high_error_percentage': round(high_error_percentage, 2),
            'tampering_score': min(tampering_score, 1.0),
            'indicators': indicators,
            'interpretation': self._interpret_results(tampering_score)
        }
    
    def _interpret_results(self, score: float) -> str:
        """Interpret tampering score"""
        if score < 0.3:
            return "Low likelihood of tampering - error levels consistent with natural compression"
        elif score < 0.6:
            return "Moderate tampering indicators - further analysis recommended"
        else:
            return "High likelihood of tampering - significant inconsistencies detected"
    
    def run_complete_analysis(self) -> Dict:
        """Run complete ELA analysis"""
        ela_array, ela_path = self.perform_ela()
        statistics = self.analyze_ela_statistics(ela_array)
        
        return {
            'ela_image_path': ela_path,
            'statistics': statistics
        }
