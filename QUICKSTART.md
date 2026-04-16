# QUICK START GUIDE
# Unified Forensic Analysis System

## Installation (5 minutes)

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Test the System
```bash
python test_system.py
```

### Step 3: Start the Application
```bash
python app.py
```

### Step 4: Access the Web Interface
Open your browser and navigate to:
```
http://localhost:5000
```

## Quick Usage

### Web Interface
1. Click "Choose File" button
2. Select an evidence file (image, document, or email)
3. Click "Start Forensic Analysis"
4. Review the results
5. Click "Generate Forensic Report" to download the report

### Supported File Types
- **Images:** JPG, JPEG, PNG
- **Documents:** PDF, DOCX
- **Emails:** EML, MSG

## Sample Analysis Workflow

### Analyzing an Image
1. Upload a JPG or PNG file
2. System automatically performs:
   - Cryptographic hash generation
   - EXIF metadata extraction
   - Error Level Analysis (ELA)
   - JPEG compression analysis
   - Noise pattern analysis
   - CNN-based tampering detection
3. Review tampering scores and indicators
4. Generate comprehensive forensic report

### Analyzing a Document
1. Upload a PDF or DOCX file
2. System automatically performs:
   - Metadata extraction
   - Tampering detection
   - Font analysis
   - Structural analysis
3. Review inconsistency scores
4. Generate forensic report

### Analyzing an Email
1. Upload an EML or MSG file
2. System automatically performs:
   - Header analysis
   - Authentication verification (SPF/DKIM/DMARC)
   - Phishing detection
   - URL analysis
3. Review phishing risk scores
4. Generate forensic report

## Understanding Results

### Risk Scores
- **Low (0-30%)**: Evidence appears authentic
- **Moderate (30-60%)**: Some indicators present, investigate further
- **High (60-100%)**: Multiple tampering/threat indicators

### Key Indicators to Watch

**For Images:**
- High ELA tampering score (>0.6)
- Double JPEG compression detected
- Inconsistent noise patterns
- Multiple duplicate features (cloning)

**For Documents:**
- Metadata inconsistencies
- Modified dates before creation dates
- Multiple fonts from different sources
- Suspicious software in metadata

**For Emails:**
- Failed SPF/DKIM/DMARC authentication
- Sender domain mismatch with links
- High urgency/threat language
- Suspicious URLs or IP addresses

## Generating Reports

Reports include:
- Case information
- Evidence hash values (for integrity verification)
- Complete analysis results
- Tampering/risk indicators
- Professional interpretations
- Examiner signature and timestamp

Reports are:
- Court-ready format
- Tamper-proof (include hashes)
- Reproducible
- Following forensic standards

## Troubleshooting

### Common Issues

**Issue:** Dependencies fail to install
**Solution:** Make sure you have Python 3.8+ and upgrade pip:
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

**Issue:** "Module not found" error
**Solution:** Make sure you're in the forensic_system directory:
```bash
cd forensic_system
python app.py
```

**Issue:** Upload fails
**Solution:** Check file size (max 50MB) and format (see supported types above)

**Issue:** Analysis takes too long
**Solution:** Large files take longer. Wait for the loading indicator to complete.

## Need Help?

1. Check the full README.md for detailed documentation
2. Review the code comments in each module
3. Run the test script to verify installation:
   ```bash
   python test_system.py
   ```

## Security Notes

- All processing is done locally
- No data sent to external servers
- Original files are never modified
- Hash verification ensures integrity
- Secure file handling and storage

## Next Steps

1. Try analyzing sample evidence files
2. Explore the Python API for programmatic use
3. Customize settings in config.py
4. Review the forensic techniques documentation
5. Generate and review sample reports

---

**Ready to Start?**

```bash
python app.py
```

Then open http://localhost:5000 in your browser!
