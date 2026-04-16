# Unified Digital Forensic Analysis System

## 🎯 Overview

A comprehensive forensic analysis system capable of performing **image forensics**, **document forensics**, and **email forensics** to identify tampering, validate authenticity, and generate court-ready forensic reports.

## ✨ Features

### 🖼 Image Forensics
- **Cryptographic Hash Generation** (MD5, SHA-1, SHA-256)
- **EXIF Metadata Extraction**
- **Error Level Analysis (ELA)** for tampering detection
- **JPEG Compression Artifact Analysis**
- **Noise Pattern Inconsistency Detection**
- **CNN-based Image Tampering Detection**

### 📄 Document Forensics
- **Metadata Analysis** (Author, timestamps, software used)
- **Document Tampering Detection**
  - Text modifications
  - Font inconsistencies
  - Structural anomalies
- **Signature & Handwriting Analysis** (coming soon)
- **Scan & Print Forensics** (coming soon)

### ✉ Email Forensics
- **Email Header Analysis**
- **Spoofing Detection** (SPF/DKIM/DMARC)
- **Phishing Detection**
  - URL analysis
  - Content analysis
  - Domain mismatch detection
- **Email Attachment Forensics**

## 🏗 Architecture

```
forensic_system/
│
├── app.py                          # Main Flask application
├── config.py                       # Configuration settings
├── requirements.txt                # Python dependencies
│
├── forensic_modules/
│   ├── image_forensics/
│   │   ├── hash_analysis.py       # Cryptographic hashing
│   │   ├── metadata_extractor.py  # EXIF extraction
│   │   ├── ela_analysis.py        # Error Level Analysis
│   │   ├── jpeg_analysis.py       # JPEG artifact detection
│   │   ├── noise_analysis.py      # Noise pattern analysis
│   │   └── cnn_tamper_detection.py # Deep learning detection
│   │
│   ├── document_forensics/
│   │   ├── metadata_analysis.py   # Document metadata
│   │   └── tamper_detection.py    # Tampering indicators
│   │
│   └── email_forensics/
│       ├── header_analysis.py     # Email header forensics
│       └── phishing_detection.py  # Phishing indicators
│
├── report_generator/
│   └── forensic_report.py         # Report generation
│
├── static/
│   ├── uploads/                   # Uploaded evidence
│   └── reports/                   # Generated reports
│
└── templates/
    └── index.html                 # Web interface
```

## 🚀 Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager

### Setup Steps

1. **Clone or download the project**

2. **Navigate to the project directory**
```bash
cd forensic_system
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Run the application**
```bash
python app.py
```

5. **Access the web interface**
Open your browser and go to: `http://localhost:5000`

## 💻 Usage

### Web Interface

1. **Upload Evidence**
   - Click "Choose File" and select your evidence
   - Supported formats: JPG, PNG, PDF, DOCX, EML, MSG

2. **Start Analysis**
   - Click "Start Forensic Analysis"
   - Wait for the analysis to complete

3. **Review Results**
   - Examine the comprehensive analysis results
   - Check tampering scores and indicators

4. **Generate Report**
   - Click "Generate Forensic Report"
   - Download the court-ready forensic report

### Python API

You can also use the forensic modules programmatically:

#### Image Analysis
```python
from forensic_modules.image_forensics.hash_analysis import HashAnalyzer
from forensic_modules.image_forensics.ela_analysis import ELAAnalyzer

# Hash analysis
hash_analyzer = HashAnalyzer('path/to/image.jpg')
hashes = hash_analyzer.calculate_hashes()

# ELA analysis
ela_analyzer = ELAAnalyzer('path/to/image.jpg')
results = ela_analyzer.run_complete_analysis()
```

#### Document Analysis
```python
from forensic_modules.document_forensics.metadata_analysis import DocumentMetadataAnalyzer

analyzer = DocumentMetadataAnalyzer('path/to/document.pdf')
results = analyzer.run_complete_analysis()
```

#### Email Analysis
```python
from forensic_modules.email_forensics.header_analysis import EmailHeaderAnalyzer
from forensic_modules.email_forensics.phishing_detection import PhishingDetector

# Header analysis
header_analyzer = EmailHeaderAnalyzer('path/to/email.eml')
header_results = header_analyzer.run_complete_analysis()

# Phishing detection
phishing_detector = PhishingDetector('path/to/email.eml')
phishing_results = phishing_detector.run_complete_analysis()
```

## 📊 Analysis Techniques

### Image Forensics

#### Error Level Analysis (ELA)
Detects areas of an image that have been modified by analyzing JPEG compression artifacts. Modified regions typically show different error levels compared to the original image.

#### JPEG Compression Analysis
Analyzes 8x8 DCT block artifacts and detects double compression, which often indicates tampering.

#### Noise Pattern Analysis
Examines noise consistency across different regions of the image. Inconsistent noise patterns suggest copy-paste tampering.

### Document Forensics

#### Metadata Analysis
Extracts and analyzes document metadata including:
- Author information
- Creation and modification timestamps
- Software and OS used
- Revision history

Detects inconsistencies that may indicate tampering.

#### Font Analysis
Examines font usage patterns to detect:
- Multiple fonts suggesting multi-source content
- Inconsistent formatting
- Copy-paste artifacts

### Email Forensics

#### Header Analysis
Analyzes email routing path and authentication:
- SPF (Sender Policy Framework)
- DKIM (DomainKeys Identified Mail)
- DMARC (Domain-based Message Authentication)

#### Phishing Detection
Identifies phishing indicators:
- Suspicious URLs
- Domain mismatches
- Urgency language
- Requests for sensitive information

## 📝 Forensic Reports

Generated reports include:

- **Case Details** - Case name, date, examiner information
- **Evidence Hash Values** - For integrity verification
- **Metadata Findings** - Complete metadata analysis
- **Tampering Indicators** - All detected anomalies
- **Risk/Confidence Scores** - Quantitative assessment
- **Examiner Notes** - Professional interpretation
- **Timestamped Conclusions** - Final assessment

Reports are:
- Court-ready format
- Tamper-proof (include evidence hashes)
- Reproducible
- Following forensic best practices

## ⚖️ Forensic Principles

This system adheres to digital forensic principles:

1. **Evidence Integrity** - Original files are never modified
2. **Reproducibility** - All analyses can be repeated
3. **Auditability** - Complete processing logs
4. **Chain of Custody** - Timestamped operations
5. **Objectivity** - Facts separated from interpretations

## 🔒 Security Considerations

- Upload size limited to 50MB
- Uploaded files are stored securely
- Hash verification ensures data integrity
- No data is transmitted externally
- All processing is done locally

## 🛠 Configuration

Edit `config.py` to customize:

```python
# Upload settings
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB

# Analysis thresholds
TAMPERING_CONFIDENCE_THRESHOLD = 0.7
PHISHING_RISK_THRESHOLD = 0.6

# Examiner information
EXAMINER_NAME = "Your Name"
ORGANIZATION = "Your Organization"
```

## 📈 Future Enhancements

- [ ] Advanced CNN model training for tampering detection
- [ ] Signature verification using deep learning
- [ ] Scanner and printer artifact analysis
- [ ] Video forensics module
- [ ] Audio forensics module
- [ ] Blockchain-based evidence logging
- [ ] Multi-language support
- [ ] Cloud deployment options

## 🤝 Contributing

This is a comprehensive forensic analysis system designed for educational and professional use. Contributions are welcome for:

- New forensic analysis techniques
- Improved detection algorithms
- Additional file format support
- Bug fixes and optimizations

## ⚠️ Disclaimer

This tool is designed for legitimate forensic analysis purposes. Users are responsible for:

- Obtaining proper authorization before analyzing evidence
- Following applicable laws and regulations
- Maintaining chain of custody
- Using results appropriately in legal proceedings

## 📚 References

Forensic techniques implemented are based on established research in digital forensics:

- ELA: Krawetz, N. (2007). A Picture's Worth
- JPEG Analysis: Farid, H. (2009). Image Forgery Detection
- Noise Analysis: Fridrich, J. (2009). Digital Image Forensics
- Email Forensics: IETF RFC Standards (SPF, DKIM, DMARC)

## 📄 License

This project is provided for educational and professional forensic analysis purposes.

## 🆘 Support

For issues, questions, or contributions:
- Create an issue in the project repository
- Contact the development team
- Refer to the inline code documentation

---

**Version:** 1.0.0  
**Last Updated:** February 2026  
**Status:** Production Ready
