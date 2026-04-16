"""
Noise Pattern Analysis Module
Detects tampering through inconsistent noise patterns
"""
import cv2
import numpy as np
from typing import Dict, Tuple
from scipy import ndimage

class NoiseAnalyzer:
    """Analyze noise patterns to detect tampering"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.image = cv2.imread(file_path)
        
    def extract_noise_residual(self) -> np.ndarray:
        """
        Extract noise residual using median filtering
        """
        gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
        
        # Apply median filter to remove image content
        median_filtered = cv2.medianBlur(gray, 5)
        
        # Subtract to get noise residual
        noise = cv2.subtract(gray, median_filtered)
        
        return noise
    
    def analyze_noise_regions(self, grid_size: int = 64) -> Dict:
        """
        Divide image into regions and analyze noise consistency
        """
        noise = self.extract_noise_residual()
        h, w = noise.shape
        
        # Divide into grid
        regions_std = []
        regions_mean = []
        # find std deviation and mean
        for i in range(0, h - grid_size, grid_size):
            for j in range(0, w - grid_size, grid_size):
                region = noise[i:i+grid_size, j:j+grid_size]
                regions_std.append(np.std(region))
                regions_mean.append(np.mean(np.abs(region)))
        
        # Analyze variance across regions
        overall_std = np.std(regions_std)
        mean_noise_level = np.mean(regions_mean)
        
        # Detect outlier regions(regions with high noise)
        threshold = np.mean(regions_std) + 2 * np.std(regions_std)
        outlier_regions = sum(1 for std in regions_std if std > threshold)
        outlier_percentage = (outlier_regions / len(regions_std)) * 100
        
        # Calculate noise inconsistency score
        inconsistency_score = 0
        indicators = []
        
        if overall_std > 2.0:
            inconsistency_score += 0.3
            indicators.append("High variance in noise levels across regions")
        
        if outlier_percentage > 10:
            inconsistency_score += 0.4
            indicators.append(f"Significant outlier regions detected ({outlier_percentage:.1f}%)")
        
        # Check for abnormally smooth regions (potential copy-paste)
        smooth_regions = sum(1 for std in regions_std if std < mean_noise_level * 0.3)
        smooth_percentage = (smooth_regions / len(regions_std)) * 100
        
        if smooth_percentage > 15:
            inconsistency_score += 0.3
            indicators.append(f"Abnormally smooth regions detected ({smooth_percentage:.1f}%)")
        
        return {
            'mean_noise_level': round(float(mean_noise_level), 2),
            'noise_variance': round(float(overall_std), 2),
            'outlier_regions_percentage': round(outlier_percentage, 2),
            'smooth_regions_percentage': round(smooth_percentage, 2),
            'inconsistency_score': round(min(inconsistency_score, 1.0), 2),
            'indicators': indicators,
            'interpretation': self._interpret_noise_analysis(inconsistency_score)
        }
    #coppy paste
    def detect_cloning(self) -> Dict:
        """
        Detect copy-paste cloning through noise pattern correlation
        """
        gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
        
        # Use  ORB for feature detection,keypoint
        #orb-computer vision algorithm uses to detect corners edges
        orb = cv2.ORB_create(nfeatures=500)
        keypoints, descriptors = orb.detectAndCompute(gray, None)
        
        if descriptors is None or len(descriptors) < 10:
            return {
                'cloning_detected': False,
                'note': 'Insufficient features for cloning detection'
            }
        
        # Match features to find duplicates
        bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
        
        try:
            matches = bf.knnMatch(descriptors, descriptors, k=2)
            
            # Filter for good matches (excluding self-matches)
            duplicate_matches = []
            for match_pair in matches:
                if len(match_pair) >= 2:
                    m, n = match_pair[0], match_pair[1]
                    if m.distance < 0.7 * n.distance and m.trainIdx != m.queryIdx:
                        # Check if keypoints are spatially separated
                        kp1 = keypoints[m.queryIdx].pt
                        kp2 = keypoints[m.trainIdx].pt
                        distance = np.sqrt((kp1[0] - kp2[0])**2 + (kp1[1] - kp2[1])**2)
                        
                        if distance > 50:  # Minimum separation
                            duplicate_matches.append(m)
            
            cloning_score = min(len(duplicate_matches) / 50.0, 1.0)
            
            return {
                'duplicate_features': len(duplicate_matches),
                'cloning_score': round(cloning_score, 2),
                'interpretation': self._interpret_cloning(cloning_score)
            }
            
        except Exception as e:
            return {'error': f'Error in cloning detection: {str(e)}'}
    
    def _interpret_noise_analysis(self, score: float) -> str:
        """Interpret noise inconsistency score"""
        if score < 0.3:
            return "Noise patterns appear consistent - no strong tampering indicators"
        elif score < 0.6:
            return "Some noise inconsistencies detected - potential tampering"
        else:
            return "Significant noise inconsistencies - strong tampering indicators"
    
    def _interpret_cloning(self, score: float) -> str:
        """Interpret cloning score"""
        if score < 0.2:
            return "No significant duplicate regions detected"
        elif score < 0.5:
            return "Some duplicate features found - possible copy-paste tampering"
        else:
            return "High number of duplicate features - likely copy-paste cloning"
    
    def run_complete_analysis(self) -> Dict:
        """Run complete noise analysis"""
        return {
            'noise_consistency': self.analyze_noise_regions(),
            'cloning_detection': self.detect_cloning()
        }
