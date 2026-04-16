"""
JPEG Compression Artifact Analysis Module
Analyzes JPEG compression patterns to detect tampering
"""
import cv2
import numpy as np
from typing import Dict, List
from PIL import Image

class JPEGAnalyzer:
    """Analyze JPEG compression artifacts"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.image = cv2.imread(file_path)
        
    def analyze_block_artifacts(self) -> Dict:
        """
        Analyze 8x8 DCT block artifacts
        JPEG compression uses 8x8 blocks
        """
        if self.image is None:
            return {'error': 'Could not load image'}
        
        gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
        h, w = gray.shape
        
        # Calculate gradients at 8-pixel intervals
        block_edges_vertical = []
        block_edges_horizontal = []
        
        for i in range(8, h, 8):
            gradient = np.abs(gray[i, :].astype(int) - gray[i-1, :].astype(int))
            block_edges_horizontal.append(np.mean(gradient))
        
        for j in range(8, w, 8):
            gradient = np.abs(gray[:, j].astype(int) - gray[:, j-1].astype(int))
            block_edges_vertical.append(np.mean(gradient))
        
        # Calculate average gradient at block boundaries vs non-boundaries
        avg_block_gradient = np.mean(block_edges_horizontal + block_edges_vertical)
        
        # Calculate gradients at non-block boundaries
        non_block_gradients = []
        for i in range(1, h, 8):
            if i % 8 != 0:
                gradient = np.abs(gray[i, :].astype(int) - gray[i-1, :].astype(int))
                non_block_gradients.append(np.mean(gradient))
        
        avg_non_block_gradient = np.mean(non_block_gradients) if non_block_gradients else 0
        
        # Block artifact indicator
        block_artifact_ratio = avg_block_gradient / (avg_non_block_gradient + 1)
        
        return {
            'avg_block_boundary_gradient': round(float(avg_block_gradient), 2),
            'avg_interior_gradient': round(float(avg_non_block_gradient), 2),
            'block_artifact_ratio': round(float(block_artifact_ratio), 2),
            'interpretation': self._interpret_block_artifacts(block_artifact_ratio)
        }
    #make it human readable,ratio -high-strong compression
    def _interpret_block_artifacts(self, ratio: float) -> str:
        """Interpret block artifact ratio"""
        if ratio > 1.3:
            return "Strong JPEG block artifacts detected - image has undergone JPEG compression"
        elif ratio > 1.1:
            return "Moderate JPEG block artifacts present"
        else:
            return "Minimal block artifacts - possible lossless format or high-quality JPEG"
    #detect if it is compressed more than one
    def detect_double_compression(self) -> Dict:
        """
        Detect double JPEG compression
        Double compression can indicate tampering
        """
        # Open image with PIL to check JPEG quantization tables
        try:
            pil_image = Image.open(self.file_path)
            
            if pil_image.format != 'JPEG':
                return {
                    'double_compression_detected': False,
                    'note': 'Not a JPEG file'
                }
            
            # Check for multiple compression indicators
            # This is a simplified check - real implementation would analyze quantization tables
            
            # Analyze histogram peaks
            gray = cv2.cvtColor(self.image, cv2.COLOR_BGR2GRAY)
            hist = cv2.calcHist([gray], [0], None, [256], [0, 256])
            
            # Look for periodic patterns in histogram (indicator of double compression)
            peaks = self._find_histogram_peaks(hist)
            
            double_compression_score = 0
            indicators = []
            
            if len(peaks) > 10:
                double_compression_score += 0.4
                indicators.append(f"Multiple histogram peaks detected ({len(peaks)})")
            
            # Check for blockiness variation
            block_analysis = self.analyze_block_artifacts()
            if block_analysis['block_artifact_ratio'] > 1.2:
                double_compression_score += 0.3
                indicators.append("Significant block artifacts present")
            
            return {
                'double_compression_score': round(double_compression_score, 2),
                'histogram_peaks': len(peaks),
                'indicators': indicators,
                'interpretation': self._interpret_double_compression(double_compression_score)
            }
            
        except Exception as e:
            return {'error': f'Error analyzing compression: {str(e)}'}
    
    #repeated compression creates periodic patterns in histogram
    def _find_histogram_peaks(self, hist: np.ndarray, threshold: float = 0.5) -> List[int]:
        """Find peaks in histogram"""
        hist = hist.flatten()
        peaks = []
        
        for i in range(1, len(hist) - 1):
            if hist[i] > hist[i-1] and hist[i] > hist[i+1]:
                if hist[i] > threshold * np.max(hist):
                    peaks.append(i)
        
        return peaks
    #score
    def _interpret_double_compression(self, score: float) -> str:
        """Interpret double compression score"""
        if score < 0.3:
            return "No strong indicators of double compression"
        elif score < 0.6:
            return "Possible double compression - image may have been re-saved"
        else:
            return "Likely double compression detected - potential tampering indicator"
    
    def run_complete_analysis(self) -> Dict:
        """Run complete JPEG analysis"""
        return {
            'block_artifacts': self.analyze_block_artifacts(),
            'double_compression': self.detect_double_compression()
        }
