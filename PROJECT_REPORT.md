# Unified Digital Forensic Analysis System
## Project Report

### 1. Introduction
The Unified Digital Forensic Analysis System is a Flask-based application designed to support digital evidence examination through a single web platform. The project brings together multiple forensic workflows so that an examiner can upload suspicious digital artifacts, run domain-specific analysis, and generate structured forensic reports. The system focuses on practical digital investigation use cases such as tampered image detection, phishing email analysis, browser activity inspection, and AI-generated face manipulation detection.

### 2. Problem Statement
Digital investigations often require separate tools for different evidence types. This creates delays, fragmented workflows, and inconsistent reporting. The goal of this project is to provide one integrated environment for handling common categories of digital evidence while maintaining forensic principles such as integrity, reproducibility, and auditability.

### 3. Objectives
- Build a unified forensic platform for analyzing digital evidence.
- Support multiple evidence categories through dedicated modules.
- Preserve uploaded evidence and avoid modifying original files.
- Generate professional, structured reports for investigation or documentation use.
- Provide a user-friendly interface that can be operated through a browser.

### 4. Scope of the Project
The current system supports the following forensic areas:
- Image forensics
- Email forensics
- Browser forensics
- Deepfake image detection
- PDF report generation
- User authentication for protected access

The project is intended for educational, research, and prototype investigation workflows. It is useful for demonstrating forensic methodology and modular evidence analysis in a practical application.

### 5. Technology Stack
- Backend: Python
- Web Framework: Flask 3.0.0
- Frontend: HTML, CSS, Jinja templates
- Image Processing: Pillow, OpenCV
- Numerical Processing: NumPy, SciPy
- Deep Learning: TensorFlow, Keras
- Report Generation: ReportLab
- Security Utilities: Werkzeug password hashing and file handling

### 6. System Architecture
The application follows a modular layered structure.

1. Presentation Layer
   The frontend consists of HTML templates for login, signup, image forensics, email forensics, browser forensics, deepfake detection, and report viewing.

2. Application Layer
   The main Flask application in `app.py` manages routing, authentication, file uploads, module selection, analysis execution, and report download.

3. Forensic Analysis Layer
   Specialized modules under `forensic_modules/` perform evidence analysis for each supported category.

4. Report Layer
   The `report_generator/forensic_report.py` module converts analysis results into structured PDF reports.

### 7. Functional Modules
#### 7.1 Image Forensics
The image forensics pipeline applies multiple techniques to identify tampering indicators:
- Hash analysis using MD5, SHA-1, and SHA-256
- Metadata extraction from image files
- Error Level Analysis for compression inconsistency detection
- JPEG artifact analysis
- Noise inconsistency analysis
- CNN-assisted tampering detection

These techniques are combined to produce an overall risk score and interpretation.

#### 7.2 Email Forensics
The email analysis module examines suspicious `.eml` and `.msg` files using:
- Header analysis
- Routing path inspection
- SPF, DKIM, and DMARC-related checks
- Phishing URL extraction and scoring
- Content analysis for urgency, threats, and sensitive information requests
- Sender domain mismatch analysis

This helps detect spoofing and likely phishing attempts.

#### 7.3 Browser Forensics
The browser module analyzes exported browser-related artifacts such as database or log files. It includes:
- Browser history analysis
- Cookie analysis
- Download analysis
- Suspicion scoring based on potentially risky activity

This module is useful for investigating browsing behavior and downloaded content.

#### 7.4 Deepfake Detection
The deepfake module is dedicated to detecting manipulated facial imagery. It uses a trained model and supporting preprocessing logic to estimate whether an uploaded image is likely real or fake. The module supports visual output artifacts stored in the static directory for inspection and reporting.

#### 7.5 Authentication and Access Control
The project includes:
- Login and signup pages
- Session-based access control
- Password hashing
- Protected analysis and report routes

This ensures that the application is not openly exposed without authentication.

#### 7.6 Report Generation
The report generator creates PDF-based forensic reports containing:
- Case details
- Evidence details
- Analytical findings
- Scores and interpretations
- Examiner metadata

This improves documentation quality and supports presentation of findings in a professional format.

### 8. Workflow of the System
The overall workflow is:

1. User logs into the application.
2. User selects a forensic module.
3. User uploads a supported evidence file.
4. The application validates the file type and stores it safely.
5. The corresponding analysis module processes the file.
6. Results are returned to the frontend.
7. The user can generate and download a PDF report.

### 9. File and Module Organization
Important project files include:
- `app.py`: main Flask application
- `config.py`: central configuration and thresholds
- `forensic_modules/image_forensics/`: image analysis components
- `forensic_modules/email_forensics/`: email analysis components
- `forensic_modules/browser_forensics/`: browser investigation components
- `forensic_modules/deepfake_forensics/`: deepfake detection logic
- `report_generator/forensic_report.py`: PDF report generation
- `templates/`: user interface pages
- `static/uploads/`: uploaded evidence storage
- `static/reports/`: generated reports
- `models/`: trained deep learning models

### 10. Forensic Principles Followed
The project is built around key forensic ideas:
- Evidence integrity through hashing
- Non-destructive analysis of uploaded files
- Repeatable analysis routines
- Timestamped report generation
- Clear separation between observations and interpretation

### 11. Security and Reliability Features
- Upload size restriction using configuration settings
- Allowed extension checks before analysis
- Secure filename handling
- Session-based authentication
- Password hashing using Werkzeug
- Local processing without dependency on external online services

### 12. Testing and Validation
The repository includes `test_system.py`, which demonstrates:
- Hash analysis execution
- Metadata extraction
- Report generation flow

The application also contains sample uploads, generated reports, and trained models that indicate practical validation during development.

### 13. Strengths of the Project
- Unified interface for multiple forensic domains
- Modular design that supports future extension
- Practical combination of rule-based and ML-based analysis
- Automated PDF report generation
- Useful for demonstrations, academic projects, and prototype investigations

### 14. Current Limitations
- Document forensics is mentioned in older documentation but is not currently exposed in the active Flask app.
- Some detection methods are heuristic and should support, not replace, expert judgment.
- The system currently targets local deployment rather than large-scale distributed usage.
- Model accuracy depends on training quality and available evidence types.

### 15. Future Enhancements
- Reintroduce and complete document forensics in the active application flow
- Add video and audio forensic modules
- Improve model explainability and confidence calibration
- Add case management and audit logging
- Support role-based access control
- Expand automated testing for every module
- Add export formats beyond PDF

### 16. Conclusion
The Unified Digital Forensic Analysis System is a strong multi-module forensic project that demonstrates how modern web development, image processing, heuristic analysis, and machine learning can be combined into one investigative platform. It provides practical support for analyzing images, emails, browser artifacts, and deepfake content while maintaining a structured reporting workflow. As a project, it shows good modular design, real-world relevance, and a clear path for future enhancement.

### 17. References
- Flask documentation
- Pillow documentation
- OpenCV documentation
- TensorFlow and Keras documentation
- ReportLab documentation
- Digital forensic concepts related to hashing, metadata analysis, email authentication, and image tampering detection
