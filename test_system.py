"""
Test Script for Forensic Analysis System
Demonstrates how to use the forensic modules programmatically
"""
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from forensic_modules.image_forensics.hash_analysis import HashAnalyzer
from forensic_modules.image_forensics.metadata_extractor import MetadataExtractor
from report_generator.forensic_report import ForensicReportGenerator

def test_image_analysis(image_path):
    """
    Test image forensic analysis
    """
    print("="*80)
    print("IMAGE FORENSIC ANALYSIS TEST")
    print("="*80)
    print(f"\nAnalyzing: {image_path}\n")
    
    # Hash Analysis
    print("1. HASH ANALYSIS")
    print("-" * 40)
    hash_analyzer = HashAnalyzer(image_path)
    hashes = hash_analyzer.calculate_hashes()
    
    for algo, value in hashes.items():
        print(f"{algo.upper()}: {value}")
    
    # Metadata Extraction
    print("\n2. METADATA EXTRACTION")
    print("-" * 40)
    metadata_extractor = MetadataExtractor(image_path)
    metadata = metadata_extractor.extract_all()
    
    if 'basic_info' in metadata:
        print("Basic Information:")
        for key, value in metadata['basic_info'].items():
            print(f"  {key}: {value}")
    
    print("\n" + "="*80)
    print("Analysis complete!")
    print("="*80)

def test_report_generation():
    """
    Test report generation
    """
    print("\n" + "="*80)
    print("REPORT GENERATION TEST")
    print("="*80)
    
    # Sample analysis results
    sample_results = {
        'hashes': {
            'md5': 'abc123def456',
            'sha256': 'xyz789uvw012'
        },
        'metadata': {
            'basic_info': {
                'filename': 'test.jpg',
                'format': 'JPEG',
                'dimensions': '1920x1080'
            }
        },
        'ela': {
            'statistics': {
                'tampering_score': 0.45,
                'interpretation': 'Moderate tampering indicators',
                'indicators': ['High variation detected']
            }
        }
    }
    
    # Generate report
    report_gen = ForensicReportGenerator(case_name="Test Case")
    report = report_gen.generate_image_report('test_image.jpg', sample_results)
    
    print("\nReport Preview (first 500 characters):")
    print("-" * 40)
    print(report[:500])
    print("...")
    
    # Save report
    output_path = 'static/reports/test_report.txt'
    os.makedirs('static/reports', exist_ok=True)
    report_gen.save_report(report, output_path)
    print(f"\nFull report saved to: {output_path}")
    
    print("\n" + "="*80)
    print("Report generation complete!")
    print("="*80)

def main():
    """
    Main test function
    """
    print("\n" + "="*80)
    print("FORENSIC ANALYSIS SYSTEM - TEST SUITE")
    print("="*80)
    
    # Test 1: Report Generation
    test_report_generation()
    
    # Test 2: Image Analysis (if image path is provided)
    if len(sys.argv) > 1:
        image_path = sys.argv[1]
        if os.path.exists(image_path):
            test_image_analysis(image_path)
        else:
            print(f"\nWarning: Image file not found: {image_path}")
    else:
        print("\nNote: To test image analysis, run:")
        print("  python test_system.py path/to/image.jpg")
    
    print("\n" + "="*80)
    print("ALL TESTS COMPLETED")
    print("="*80)
    print("\nTo start the web interface, run:")
    print("  python app.py")
    print("\nThen open http://localhost:5000 in your browser")
    print("="*80 + "\n")

if __name__ == '__main__':
    main()
