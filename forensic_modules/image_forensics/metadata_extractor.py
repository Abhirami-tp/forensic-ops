"""
Metadata Extraction Module for Image Forensics
Extracts EXIF and image metadata
"""
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from typing import Dict, Any
import os
from datetime import datetime

class MetadataExtractor:
    """Extract comprehensive metadata from images"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.image = Image.open(file_path)
        
    def extract_basic_info(self) -> Dict[str, Any]:
        """Extract basic image information"""
        file_stats = os.stat(self.file_path)
        
        return {
            'filename': os.path.basename(self.file_path),
            'file_size': file_stats.st_size,
            'file_size_mb': round(file_stats.st_size / (1024 * 1024), 2),
            'format': self.image.format,
            'mode': self.image.mode,
            'dimensions': f"{self.image.width}x{self.image.height}",
            'width': self.image.width,
            'height': self.image.height,
            'created': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
            'modified': datetime.fromtimestamp(file_stats.st_mtime).isoformat()
        }
    
    def extract_exif(self) -> Dict[str, Any]:
        """Extract EXIF metadata"""
        exif_data = {}
        
        try:
            exif = self.image._getexif()
            if exif is None:
                return {'status': 'No EXIF data found'}
            
            for tag_id, value in exif.items():
                tag = TAGS.get(tag_id, tag_id)
                
                # Handle GPS data separately
                if tag == 'GPSInfo':
                    gps_data = {}
                    for gps_tag_id, gps_value in value.items():
                        gps_tag = GPSTAGS.get(gps_tag_id, gps_tag_id)
                        gps_data[gps_tag] = str(gps_value)
                    exif_data['GPSInfo'] = gps_data
                else:
                    # Convert to string for JSON serialization
                    exif_data[tag] = str(value)
                    
        except AttributeError:
            return {'status': 'No EXIF data available'}
        except Exception as e:
            return {'status': f'Error extracting EXIF: {str(e)}'}
        
        return exif_data
    
    def extract_all(self) -> Dict[str, Any]:
        """Extract all available metadata"""
        return {
            'basic_info': self.extract_basic_info(),
            'exif_data': self.extract_exif()
        }
    
    def get_camera_info(self) -> Dict[str, str]:
        """Extract camera-specific information"""
        exif = self.extract_exif()
        
        camera_info = {
            'make': exif.get('Make', 'Unknown'),
            'model': exif.get('Model', 'Unknown'),
            'software': exif.get('Software', 'Unknown'),
            'datetime': exif.get('DateTime', 'Unknown'),
            'datetime_original': exif.get('DateTimeOriginal', 'Unknown')
        }
        
        return camera_info
