"""
Forensic Report Generator
Creates comprehensive, court-ready forensic reports in PDF format
"""
from datetime import datetime
from typing import Dict, Any
import json
import os
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.platypus import Image as RLImage
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.lib.utils import ImageReader

class ForensicReportGenerator:
    """Generate detailed forensic analysis reports in PDF format"""
    
    def __init__(self, case_name: str = "Forensic Analysis"):
        self.case_name = case_name
        self.timestamp = datetime.now()
        self.examiner = "Digital Forensic Examiner"
        self.organization = "Forensic Analysis Lab"
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
        
    def _setup_custom_styles(self):
        """Setup custom paragraph styles"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='ReportTitle',
            parent=self.styles['Title'],
            fontSize=18,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading1'],
            fontSize=14,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold',
            borderWidth=1,
            borderColor=colors.HexColor('#3498db'),
            borderPadding=5,
            backColor=colors.HexColor('#ecf0f1')
        ))
        
        # Subsection header
        self.styles.add(ParagraphStyle(
            name='SubsectionHeader',
            parent=self.styles['Heading2'],
            fontSize=12,
            textColor=colors.HexColor('#34495e'),
            spaceAfter=8,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))
        
        # Body text
        self.styles.add(ParagraphStyle(
            name='ReportBody',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=6,
            alignment=TA_JUSTIFY
        ))
        
        # Code/Data style
        self.styles.add(ParagraphStyle(
            name='CodeStyle',
            parent=self.styles['Code'],
            fontSize=9,
            textColor=colors.HexColor('#27ae60'),
            fontName='Courier',
            leftIndent=20
        ))
        
    def _create_header_table(self):
        """Create report header table"""
        data = [
            ['FORENSIC ANALYSIS REPORT'],
            [f'Case: {self.case_name}'],
            [f'Date: {self.timestamp.strftime("%Y-%m-%d %H:%M:%S")}'],
            [f'Examiner: {self.examiner}']
        ]
        
        table = Table(data, colWidths=[6.5*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 16),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('TOPPADDING', (0, 1), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        
        return table
    
    def _create_info_table(self, data_dict: Dict, title: str = None) -> Table:
        """Create a formatted table for information display"""
        table_data = []
        
        if title:
            table_data.append([title, ''])
        
        for key, value in data_dict.items():
            # Format key (make it readable)
            formatted_key = key.replace('_', ' ').title() + ':'
            formatted_value = str(value) if value is not None else 'N/A'
            table_data.append([formatted_key, formatted_value])
        
        table = Table(table_data, colWidths=[2*inch, 4.5*inch])
        
        style_list = [
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#2c3e50')),
            ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 0), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ]
        
        if title:
            style_list.extend([
                ('SPAN', (0, 0), (1, 0)),
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495e')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, 0), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ])
        
        table.setStyle(TableStyle(style_list))
        return table
    
    def _create_indicator_list(self, indicators: list, risk_level: str = "MEDIUM") -> list:
        """Create formatted indicator list"""
        elements = []
        
        if not indicators:
            elements.append(Paragraph(
                "✓ No significant indicators detected",
                self.styles['ReportBody']
            ))
            return elements
        
        # Risk color coding
        risk_colors = {
            "LOW": colors.HexColor('#27ae60'),
            "MEDIUM": colors.HexColor('#f39c12'),
            "HIGH": colors.HexColor('#e74c3c')
        }
        
        risk_color = risk_colors.get(risk_level.upper(), colors.orange)
        
        for indicator in indicators:
            bullet = f"<font color='#{risk_color.hexval()[2:]}'> ⚠ </font> {indicator}"
            elements.append(Paragraph(bullet, self.styles['ReportBody']))
            elements.append(Spacer(1, 4))
        
        return elements
    
    def _build_scaled_image(self, image_path: str, max_width: float, max_height: float):
        """Create a report image that fits inside max bounds while preserving aspect ratio."""
        try:
            reader = ImageReader(image_path)
            img_width, img_height = reader.getSize()
            if not img_width or not img_height:
                return None

            scale = min(max_width / float(img_width), max_height / float(img_height), 1.0)
            return RLImage(image_path, width=img_width * scale, height=img_height * scale)
        except Exception:
            return None

    def generate_image_report(self, file_path: str, analysis_results: Dict) -> str:
        """Generate PDF forensic report for image analysis"""
        
        # Create output path
        output_path = os.path.join('static', 'reports', f'image_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf')
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Create PDF
        doc = SimpleDocTemplate(output_path, pagesize=letter,
                               topMargin=0.5*inch, bottomMargin=0.5*inch,
                               leftMargin=0.75*inch, rightMargin=0.75*inch)
        
        story = []
        
        # Header
        story.append(self._create_header_table())
        story.append(Spacer(1, 0.3*inch))
        
        # Evidence Type
        story.append(Paragraph("IMAGE FORENSICS ANALYSIS", self.styles['ReportTitle']))
        story.append(Spacer(1, 0.2*inch))
        
        # Evidence Details
        story.append(Paragraph("EVIDENCE DETAILS", self.styles['SectionHeader']))
        evidence_data = {
            'File Name': os.path.basename(file_path),
            'File Path': file_path,
            'Analysis Type': 'Image Forensics'
        }
        story.append(self._create_info_table(evidence_data))
        story.append(Spacer(1, 0.2*inch))

        # Selected/uploaded evidence image
        story.append(Paragraph("SELECTED EVIDENCE IMAGE", self.styles['SectionHeader']))
        if os.path.exists(file_path):
            evidence_img = self._build_scaled_image(file_path, max_width=5.8*inch, max_height=4.6*inch)
            if evidence_img is not None:
                story.append(evidence_img)
            else:
                story.append(Paragraph("Unable to render the uploaded image preview in this report.", self.styles['ReportBody']))
        else:
            story.append(Paragraph("Uploaded image file was not found at report generation time.", self.styles['ReportBody']))
        story.append(Spacer(1, 0.2*inch))
        
        # Cryptographic Hashes
        if 'hashes' in analysis_results:
            story.append(Paragraph("CRYPTOGRAPHIC HASH VALUES", self.styles['SectionHeader']))
            story.append(self._create_info_table(analysis_results['hashes']))
            story.append(Spacer(1, 0.2*inch))
        
        # Metadata
        if 'metadata' in analysis_results:
            story.append(Paragraph("METADATA ANALYSIS", self.styles['SectionHeader']))
            
            if 'basic_info' in analysis_results['metadata']:
                story.append(Paragraph("Basic Information:", self.styles['SubsectionHeader']))
                story.append(self._create_info_table(analysis_results['metadata']['basic_info']))
                story.append(Spacer(1, 0.1*inch))
            
            if 'exif_data' in analysis_results['metadata']:
                exif_data = analysis_results['metadata']['exif_data']
                if isinstance(exif_data, dict) and exif_data:
                    story.append(Paragraph("EXIF Data (Sample):", self.styles['SubsectionHeader']))
                    # Limit EXIF data to prevent overwhelming the report
                    limited_exif = dict(list(exif_data.items())[:15])
                    story.append(self._create_info_table(limited_exif))
            
            story.append(Spacer(1, 0.2*inch))
        
        # Error Level Analysis
        if 'ela' in analysis_results and 'statistics' in analysis_results['ela']:
            story.append(Paragraph("ERROR LEVEL ANALYSIS (ELA)", self.styles['SectionHeader']))
            ela_stats = analysis_results['ela']['statistics']
            
            ela_data = {
                'Mean Error Level': ela_stats.get('mean_error_level', 'N/A'),
                'Std Error Level': ela_stats.get('std_error_level', 'N/A'),
                'Max Error Level': ela_stats.get('max_error_level', 'N/A'),
                'Tampering Score': ela_stats.get('tampering_score', 'N/A')
            }
            story.append(self._create_info_table(ela_data))
            
            if ela_stats.get('indicators'):
                story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph("Indicators:", self.styles['SubsectionHeader']))
                story.extend(self._create_indicator_list(ela_stats['indicators']))
            
            story.append(Spacer(1, 0.2*inch))
        
        # JPEG Analysis
        if 'jpeg_analysis' in analysis_results:
            story.append(Paragraph("JPEG COMPRESSION ANALYSIS", self.styles['SectionHeader']))
            
            jpeg = analysis_results['jpeg_analysis']
            jpeg_data = {}
            
            if 'block_artifacts' in jpeg:
                jpeg_data['Block Artifact Ratio'] = jpeg['block_artifacts'].get('block_artifact_ratio', 'N/A')
            
            if 'double_compression' in jpeg:
                jpeg_data['Double Compression Score'] = jpeg['double_compression'].get('double_compression_score', 'N/A')
            
            if jpeg_data:
                story.append(self._create_info_table(jpeg_data))
            
            story.append(Spacer(1, 0.2*inch))

        # CNN / Deep Learning Analysis
        if 'cnn_analysis' in analysis_results:
            story.append(Paragraph("DEEP LEARNING TAMPERING ANALYSIS", self.styles['SectionHeader']))
            cnn = analysis_results['cnn_analysis']

            tamper_prob = cnn.get('tampering_probability', cnn.get('heuristic_tampering_score', 0))
            cnn_data = {
                'Prediction': cnn.get('prediction_label', 'N/A'),
                'Tampering Probability': tamper_prob,
                'Confidence': cnn.get('confidence', 'N/A'),
                'Model Status': cnn.get('model_status', 'N/A')
            }
            story.append(self._create_info_table(cnn_data))

            if cnn.get('interpretation'):
                story.append(Spacer(1, 0.08*inch))
                story.append(Paragraph(f"Interpretation: {cnn.get('interpretation')}", self.styles['ReportBody']))

            if cnn.get('indicators'):
                story.append(Spacer(1, 0.08*inch))
                story.append(Paragraph("Indicators:", self.styles['SubsectionHeader']))
                story.extend(self._create_indicator_list(cnn.get('indicators', [])))

            gradcam_overlay_path = cnn.get('gradcam_overlay_path')
            if gradcam_overlay_path and os.path.exists(gradcam_overlay_path):
                story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph("Grad-CAM Visualization (Red = suspicious regions):", self.styles['SubsectionHeader']))
                try:
                    gradcam_img = RLImage(gradcam_overlay_path, width=5.2*inch, height=3.5*inch)
                    story.append(gradcam_img)
                except Exception:
                    pass

            story.append(Spacer(1, 0.2*inch))

        # Overall Assessment
        story.append(Paragraph("OVERALL ASSESSMENT", self.styles['SectionHeader']))
        
        # Prefer combined score if available, otherwise fallback to ELA.
        tampering_score = 0
        contributing_scores = {}
        if 'overall_assessment' in analysis_results:
            tampering_score = analysis_results['overall_assessment'].get('risk_score', 0)
            contributing_scores = analysis_results['overall_assessment'].get('contributing_scores', {})
        elif 'ela' in analysis_results and 'statistics' in analysis_results['ela']:
            tampering_score = analysis_results['ela']['statistics'].get('tampering_score', 0)
        
        risk_level = "LOW" if tampering_score < 0.3 else "MEDIUM" if tampering_score < 0.6 else "HIGH"
        factor_summary = "No component scores available."
        if contributing_scores:
            factor_summary = ", ".join(
                f"{name.title()}: {score:.2f}" if isinstance(score, (int, float)) else f"{name.title()}: {score}"
                for name, score in contributing_scores.items()
            )
        
        assessment_text = f"""
        <b>Risk Level:</b> {risk_level}<br/>
        <b>Combined Image Risk Score:</b> {tampering_score if isinstance(tampering_score, str) else f'{tampering_score:.2f}'}<br/>
        <b>Contributing Signals:</b> {factor_summary}<br/><br/>
        This forensic analysis employed industry-standard techniques including cryptographic hashing,
        EXIF metadata extraction, Error Level Analysis (ELA), JPEG artifact analysis, CNN tampering detection,
        and complementary pixel-level artifact assessment.
        Results should be interpreted in conjunction with other evidence and investigative findings.
        """
        
        story.append(Paragraph(assessment_text, self.styles['ReportBody']))
        story.append(Spacer(1, 0.3*inch))
        
        # Build PDF
        doc.build(story)
        
        return output_path
    
    def generate_email_report(self, file_path: str, analysis_results: Dict) -> str:
        """Generate PDF forensic report for email analysis"""
        
        # Create output path
        output_path = os.path.join('static', 'reports', f'email_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf')
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Create PDF
        doc = SimpleDocTemplate(output_path, pagesize=letter,
                               topMargin=0.5*inch, bottomMargin=0.5*inch,
                               leftMargin=0.75*inch, rightMargin=0.75*inch)
        
        story = []
        
        # Header
        story.append(self._create_header_table())
        story.append(Spacer(1, 0.3*inch))
        
        # Evidence Type
        story.append(Paragraph("EMAIL FORENSICS ANALYSIS", self.styles['ReportTitle']))
        story.append(Spacer(1, 0.2*inch))
        
        # Evidence Details
        story.append(Paragraph("EVIDENCE DETAILS", self.styles['SectionHeader']))
        evidence_data = {
            'File Name': os.path.basename(file_path),
            'File Path': file_path,
            'Analysis Type': 'Email Forensics'
        }
        story.append(self._create_info_table(evidence_data))
        story.append(Spacer(1, 0.2*inch))
        
        # Email Header Analysis
        if 'header_analysis' in analysis_results:
            story.append(Paragraph("EMAIL HEADER ANALYSIS", self.styles['SectionHeader']))
            
            header = analysis_results['header_analysis']
            
            if 'basic_headers' in header:
                story.append(Paragraph("Basic Headers:", self.styles['SubsectionHeader']))
                story.append(self._create_info_table(header['basic_headers']))
                story.append(Spacer(1, 0.1*inch))
            
            if 'authentication' in header:
                story.append(Paragraph("Authentication Results:", self.styles['SubsectionHeader']))
                auth = header['authentication']
                
                auth_data = {
                    'SPF Status': auth.get('spf_status', 'N/A'),
                    'DKIM Status': auth.get('dkim_status', 'N/A'),
                    'DMARC Status': auth.get('dmarc_status', 'N/A'),
                    'Interpretation': auth.get('interpretation', 'N/A')
                }
                story.append(self._create_info_table(auth_data))
            
            if 'manipulation_detection' in header:
                story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph("Header Manipulation Detection:", self.styles['SubsectionHeader']))
                manip = header['manipulation_detection']
                
                if manip.get('indicators'):
                    risk_level = "LOW" if manip.get('suspicion_score', 0) < 0.3 else "MEDIUM" if manip.get('suspicion_score', 0) < 0.6 else "HIGH"
                    story.extend(self._create_indicator_list(manip['indicators'], risk_level))
            
            story.append(Spacer(1, 0.2*inch))
        
        # Phishing Analysis
        if 'phishing_analysis' in analysis_results:
            story.append(Paragraph("PHISHING ANALYSIS", self.styles['SectionHeader']))
            
            phish = analysis_results['phishing_analysis']
            
            phish_data = {
                'Overall Phishing Score': f"{phish.get('overall_phishing_score', 0):.2f}",
                'Risk Level': phish.get('overall_interpretation', 'N/A')
            }
            story.append(self._create_info_table(phish_data))
            story.append(Spacer(1, 0.1*inch))
            
            if 'url_analysis' in phish:
                story.append(Paragraph("URL Analysis:", self.styles['SubsectionHeader']))
                url = phish['url_analysis']
                
                url_data = {
                    'Total URLs': url.get('total_urls', 0),
                    'Suspicious URLs': url.get('suspicious_count', 0),
                    'Risk Score': f"{url.get('risk_score', 0):.2f}"
                }
                story.append(self._create_info_table(url_data))
                
                if url.get('suspicious_urls'):
                    story.append(Spacer(1, 0.1*inch))
                    story.append(Paragraph("Suspicious URLs Detected:", self.styles['SubsectionHeader']))
                    
                    for sus_url in url['suspicious_urls'][:5]:  # Limit to 5
                        url_text = f"<b>URL:</b> {sus_url.get('url', 'N/A')}<br/><b>Risk:</b> {sus_url.get('risk_score', 0):.2f}"
                        story.append(Paragraph(url_text, self.styles['ReportBody']))
                        story.append(Spacer(1, 0.05*inch))
            
            if 'content_analysis' in phish:
                story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph("Content Analysis:", self.styles['SubsectionHeader']))
                content = phish['content_analysis']
                
                if content.get('indicators'):
                    risk_level = "LOW" if content.get('risk_score', 0) < 0.3 else "MEDIUM" if content.get('risk_score', 0) < 0.6 else "HIGH"
                    story.extend(self._create_indicator_list(content['indicators'], risk_level))
            
            story.append(Spacer(1, 0.2*inch))
        
        # Overall Assessment
        story.append(Paragraph("OVERALL ASSESSMENT", self.styles['SectionHeader']))
        
        # Get overall phishing score
        phish_score = 0
        if 'phishing_analysis' in analysis_results:
            phish_score = analysis_results['phishing_analysis'].get('overall_phishing_score', 0)
        
        risk_level = "LOW" if phish_score < 0.3 else "MEDIUM" if phish_score < 0.6 else "HIGH"
        
        assessment_text = f"""
        <b>Phishing Risk Level:</b> {risk_level}<br/>
        <b>Overall Phishing Score:</b> {phish_score:.2f}<br/><br/>
        Email forensic analysis complete. The analysis examined email headers, authentication records,
        URL safety, and content indicators. Results indicate the likelihood of this email being
        a phishing attempt or containing malicious content. Consider this assessment alongside
        other security protocols and investigative procedures.
        """
        
        story.append(Paragraph(assessment_text, self.styles['ReportBody']))
        story.append(Spacer(1, 0.3*inch))
        
        # Build PDF
        doc.build(story)
        
        return output_path

    def generate_deepfake_report(self, file_path: str, analysis_results: Dict) -> str:
        """Generate PDF forensic report for deepfake analysis."""
        output_path = os.path.join('static', 'reports', f'deepfake_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf')
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            topMargin=0.5 * inch,
            bottomMargin=0.5 * inch,
            leftMargin=0.75 * inch,
            rightMargin=0.75 * inch
        )

        story = []
        story.append(self._create_header_table())
        story.append(Spacer(1, 0.3 * inch))

        story.append(Paragraph("DEEPFAKE FORENSICS ANALYSIS", self.styles['ReportTitle']))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("EVIDENCE DETAILS", self.styles['SectionHeader']))
        evidence_data = {
            'File Name': os.path.basename(file_path),
            'File Path': file_path,
            'Analysis Type': 'Deepfake Forensics'
        }
        story.append(self._create_info_table(evidence_data))
        story.append(Spacer(1, 0.2 * inch))

        deepfake = analysis_results.get('deepfake_analysis', {})
        if not deepfake:
            story.append(Paragraph("DEEPFAKE RESULTS", self.styles['SectionHeader']))
            story.append(Paragraph("No deepfake analysis results found in payload.", self.styles['ReportBody']))
            doc.build(story)
            return output_path

        story.append(Paragraph("MODEL INFERENCE", self.styles['SectionHeader']))
        model_data = {
            'Prediction Label': deepfake.get('prediction_label', 'N/A'),
            'Deepfake Probability': deepfake.get('deepfake_probability', 'N/A'),
            'Authentic Probability': deepfake.get('authentic_probability', 'N/A'),
            'Confidence': deepfake.get('confidence', 'N/A'),
            'Model Status': deepfake.get('model_status', 'N/A'),
            'Model Path': deepfake.get('model_path', 'N/A')
        }
        story.append(self._create_info_table(model_data))
        if deepfake.get('interpretation'):
            story.append(Spacer(1, 0.1 * inch))
            story.append(Paragraph(f"Interpretation: {deepfake.get('interpretation')}", self.styles['ReportBody']))
        story.append(Spacer(1, 0.2 * inch))

        face = deepfake.get('face_detection', {})
        story.append(Paragraph("FACE DETECTION", self.styles['SectionHeader']))
        face_data = {
            'Faces Detected': face.get('total_faces_detected', 0),
            'Analysis Target': face.get('analysis_target', 'N/A'),
            'Bounding Boxes': str(face.get('face_boxes', []))
        }
        story.append(self._create_info_table(face_data))
        story.append(Spacer(1, 0.1 * inch))

        def _try_add_image(path_or_url: str, caption: str, width=5.2 * inch, height=3.0 * inch):
            if not path_or_url:
                return
            local_path = path_or_url
            if isinstance(path_or_url, str) and path_or_url.startswith('/'):
                local_path = path_or_url.lstrip('/')
            if os.path.exists(local_path):
                story.append(Paragraph(caption, self.styles['SubsectionHeader']))
                try:
                    story.append(RLImage(local_path, width=width, height=height))
                    story.append(Spacer(1, 0.08 * inch))
                except Exception:
                    pass

        _try_add_image(face.get('face_detection_image_url'), "Detected Face Bounding Boxes:")
        _try_add_image(face.get('analysis_face_crop_url'), "Face Crop Used For Analysis:")
        story.append(Spacer(1, 0.15 * inch))

        xai = deepfake.get('explainability', {})
        story.append(Paragraph("EXPLAINABLE AI (GRAD-CAM)", self.styles['SectionHeader']))
        xai_data = {
            'Grad-CAM Available': xai.get('gradcam_available', False),
            'Grad-CAM Layer': xai.get('gradcam_layer', 'N/A'),
            'Grad-CAM Error': xai.get('gradcam_error', 'N/A')
        }
        story.append(self._create_info_table(xai_data))
        _try_add_image(xai.get('gradcam_overlay_url'), "Grad-CAM Overlay (Red = suspected manipulation):")
        _try_add_image(xai.get('gradcam_heatmap_url'), "Grad-CAM Heatmap:", height=2.6 * inch)
        story.append(Spacer(1, 0.15 * inch))

        metadata = deepfake.get('metadata_analysis', {})
        story.append(Paragraph("METADATA ANALYSIS", self.styles['SectionHeader']))
        meta_data = {
            'File Type': metadata.get('file_type', 'N/A'),
            'Resolution': metadata.get('resolution', 'N/A'),
            'Creation Date': metadata.get('creation_date', 'N/A'),
            'Camera Model': metadata.get('camera_model', 'N/A'),
            'Editing Software': metadata.get('editing_software', 'N/A'),
            'Editing Software Flag': metadata.get('editing_software_flag', False)
        }
        story.append(self._create_info_table(meta_data))
        indicators = metadata.get('metadata_indicators', [])
        if indicators:
            story.append(Spacer(1, 0.08 * inch))
            story.extend(self._create_indicator_list(indicators, "MEDIUM"))
        story.append(Spacer(1, 0.15 * inch))

        noise = deepfake.get('noise_analysis', {})
        story.append(Paragraph("NOISE PATTERN ANALYSIS", self.styles['SectionHeader']))
        noise_data = {
            'Noise Consistency Score': noise.get('noise_consistency_score', 'N/A'),
            'Cloning Score': noise.get('cloning_score', 'N/A'),
            'Interpretation': noise.get('noise_interpretation', 'N/A'),
            'Synthetic Artifact Indicators': '; '.join(noise.get('possible_synthetic_artifacts', [])) or 'None'
        }
        story.append(self._create_info_table(noise_data))
        story.append(Spacer(1, 0.15 * inch))

        compression = deepfake.get('compression_analysis', {})
        story.append(Paragraph("COMPRESSION ARTIFACT ANALYSIS", self.styles['SectionHeader']))
        comp_data = {
            'Compression Quality Score': compression.get('compression_quality_score', 'N/A'),
            'Artifact Presence': compression.get('artifact_presence', 'N/A'),
            'Block Artifact Ratio': compression.get('block_artifact_ratio', 'N/A'),
            'Double Compression Score': compression.get('double_compression_score', 'N/A'),
            'Interpretation': compression.get('compression_interpretation', 'N/A')
        }
        story.append(self._create_info_table(comp_data))
        comp_ind = compression.get('artifact_indicators', [])
        if comp_ind:
            story.append(Spacer(1, 0.08 * inch))
            story.extend(self._create_indicator_list(comp_ind, "MEDIUM"))
        story.append(Spacer(1, 0.15 * inch))

        gan = deepfake.get('gan_artifact_analysis', {})
        story.append(Paragraph("GAN ARTIFACT DETECTION", self.styles['SectionHeader']))
        gan_data = {
            'GAN Artifact Score': gan.get('gan_artifact_score', 'N/A'),
            'Interpretation': gan.get('interpretation', 'N/A')
        }
        story.append(self._create_info_table(gan_data))
        story.append(Spacer(1, 0.15 * inch))

        info = deepfake.get('evidence_info', {})
        story.append(Paragraph("FORENSIC EVIDENCE INFORMATION", self.styles['SectionHeader']))
        info_data = {
            'Evidence ID': info.get('evidence_id', 'N/A'),
            'Case ID': info.get('case_id', 'N/A'),
            'Analysis Timestamp': info.get('analysis_timestamp', 'N/A'),
            'Model Version': info.get('model_version', 'N/A')
        }
        story.append(self._create_info_table(info_data))
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("FORENSIC CONCLUSION", self.styles['SectionHeader']))
        story.append(Paragraph(deepfake.get('forensic_conclusion', 'Conclusion unavailable.'), self.styles['ReportBody']))
        story.append(Spacer(1, 0.2 * inch))

        doc.build(story)
        return output_path

    def generate_browser_report(self, file_path: str, analysis_results: Dict) -> str:
        """Generate PDF forensic report for browser analysis."""
        output_path = os.path.join('static', 'reports', f'browser_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf')
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            topMargin=0.5 * inch,
            bottomMargin=0.5 * inch,
            leftMargin=0.75 * inch,
            rightMargin=0.75 * inch
        )

        story = []
        story.append(self._create_header_table())
        story.append(Spacer(1, 0.3 * inch))

        story.append(Paragraph("BROWSER FORENSICS ANALYSIS", self.styles['ReportTitle']))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("EVIDENCE DETAILS", self.styles['SectionHeader']))
        evidence_data = {
            'File Name': os.path.basename(file_path),
            'File Path': file_path,
            'Analysis Type': 'Browser Forensics'
        }
        story.append(self._create_info_table(evidence_data))
        story.append(Spacer(1, 0.2 * inch))

        overall = analysis_results.get('overall_assessment', {})
        if overall:
            story.append(Paragraph("OVERALL ASSESSMENT", self.styles['SectionHeader']))
            overall_data = {
                'Risk Score': overall.get('risk_score', 'N/A'),
                'Interpretation': overall.get('interpretation', 'N/A'),
                'History Score': overall.get('contributing_scores', {}).get('browsing_history', 'N/A'),
                'Cookie Score': overall.get('contributing_scores', {}).get('tracking_cookies', 'N/A'),
                'Download Score': overall.get('contributing_scores', {}).get('downloads', 'N/A'),
            }
            story.append(self._create_info_table(overall_data))
            story.append(Spacer(1, 0.2 * inch))

        history = analysis_results.get('history_analysis', {})
        if history:
            story.append(Paragraph("BROWSING HISTORY ANALYSIS", self.styles['SectionHeader']))

            visit_summary = history.get('visit_summary', {})
            if visit_summary:
                top_urls = visit_summary.get('top_visited_urls', [])
                visit_data = {
                    'Total Visits': visit_summary.get('total_visits', 0),
                    'Unique URLs': visit_summary.get('unique_urls', 0),
                    'Unique Domains': visit_summary.get('unique_domains', 0),
                    'Top Visited URLs': '; '.join(
                        f"{item.get('url', 'N/A')} ({item.get('visits', 0)})" for item in top_urls[:5]
                    ) or 'None'
                }
                story.append(self._create_info_table(visit_data, "Visit Summary"))
                story.append(Spacer(1, 0.1 * inch))

            suspicious = history.get('suspicious_activity', {})
            if suspicious:
                suspicious_data = {
                    'Flagged URLs': suspicious.get('flagged_count', 0),
                    'Suspicion Score': suspicious.get('suspicion_score', 0),
                    'Interpretation': suspicious.get('interpretation', 'N/A'),
                }
                story.append(self._create_info_table(suspicious_data, "Suspicious Activity"))
                if suspicious.get('indicators'):
                    story.append(Spacer(1, 0.08 * inch))
                    story.extend(self._create_indicator_list(suspicious['indicators'], "MEDIUM"))
                flagged_urls = suspicious.get('flagged_urls', [])
                if flagged_urls:
                    story.append(Spacer(1, 0.08 * inch))
                    story.append(Paragraph("Flagged URLs (Sample):", self.styles['SubsectionHeader']))
                    for item in flagged_urls[:8]:
                        reasons = '; '.join(item.get('reasons', [])) or 'No reasons recorded'
                        line = f"{item.get('url', 'N/A')} | Visits: {item.get('visit_count', 0)} | {reasons}"
                        story.append(Paragraph(line, self.styles['ReportBody']))
                        story.append(Spacer(1, 0.04 * inch))

            timeline = history.get('timeline_analysis', {})
            if timeline:
                story.append(Spacer(1, 0.1 * inch))
                timeline_data = {
                    'Timestamped Visits': timeline.get('total_timestamped', 0),
                    'Off-Hours Visits': timeline.get('off_hours_visits', 0),
                }
                story.append(self._create_info_table(timeline_data, "Timeline Analysis"))
                if timeline.get('indicators'):
                    story.append(Spacer(1, 0.08 * inch))
                    story.extend(self._create_indicator_list(timeline['indicators'], "MEDIUM"))
            story.append(Spacer(1, 0.2 * inch))

        cookies = analysis_results.get('cookie_analysis', {})
        if cookies:
            story.append(Paragraph("COOKIE ANALYSIS", self.styles['SectionHeader']))

            cookie_summary = cookies.get('cookie_summary', {})
            if cookie_summary:
                story.append(self._create_info_table(cookie_summary, "Cookie Summary"))
                story.append(Spacer(1, 0.1 * inch))

            tracking = cookies.get('tracking_analysis', {})
            if tracking:
                tracking_data = {
                    'Tracking Cookies': tracking.get('tracking_count', 0),
                    'Suspicion Score': tracking.get('suspicion_score', 0),
                    'Interpretation': tracking.get('interpretation', 'N/A'),
                }
                story.append(self._create_info_table(tracking_data, "Tracking Analysis"))
                tracked = tracking.get('tracking_cookies', [])
                if tracked:
                    story.append(Spacer(1, 0.08 * inch))
                    story.append(Paragraph("Tracking Cookies (Sample):", self.styles['SubsectionHeader']))
                    for item in tracked[:8]:
                        reasons = '; '.join(item.get('reasons', [])) or 'No reasons recorded'
                        line = f"{item.get('name', 'N/A')} @ {item.get('domain', 'N/A')} | {reasons}"
                        story.append(Paragraph(line, self.styles['ReportBody']))
                        story.append(Spacer(1, 0.04 * inch))

            persistence = cookies.get('persistence_analysis', {})
            if persistence:
                story.append(Spacer(1, 0.1 * inch))
                persistence_data = {
                    'Long-Lived Cookies': persistence.get('long_lived_count', 0),
                    'Suspicion Score': persistence.get('suspicion_score', 0),
                    'Interpretation': persistence.get('interpretation', 'N/A'),
                }
                story.append(self._create_info_table(persistence_data, "Persistence Analysis"))
            story.append(Spacer(1, 0.2 * inch))

        downloads = analysis_results.get('download_analysis', {})
        if downloads:
            story.append(Paragraph("DOWNLOAD ANALYSIS", self.styles['SectionHeader']))

            download_summary = downloads.get('download_summary', {})
            if download_summary:
                story.append(self._create_info_table(download_summary, "Download Summary"))
                story.append(Spacer(1, 0.1 * inch))

            risky = downloads.get('risky_downloads', {})
            if risky:
                risky_data = {
                    'Risky Downloads': risky.get('risky_count', 0),
                    'Suspicion Score': risky.get('suspicion_score', 0),
                    'Interpretation': risky.get('interpretation', 'N/A'),
                }
                story.append(self._create_info_table(risky_data, "Risky Downloads"))
                risky_items = risky.get('risky_downloads', [])
                if risky_items:
                    story.append(Spacer(1, 0.08 * inch))
                    story.append(Paragraph("Flagged Downloads (Sample):", self.styles['SubsectionHeader']))
                    for item in risky_items[:8]:
                        reasons = '; '.join(item.get('reasons', [])) or 'No reasons recorded'
                        line = f"{item.get('filename', 'N/A')} | Risk: {item.get('risk_level', 'N/A')} | {reasons}"
                        story.append(Paragraph(line, self.styles['ReportBody']))
                        story.append(Spacer(1, 0.04 * inch))
            story.append(Spacer(1, 0.2 * inch))

        if analysis_results.get('status') == 'error':
            story.append(Paragraph("ERROR DETAILS", self.styles['SectionHeader']))
            story.append(Paragraph(str(analysis_results.get('error', 'Unknown analysis error')), self.styles['ReportBody']))

        doc.build(story)
        return output_path
    
    def save_report(self, report: str, output_path: str):
        """Save report to file (legacy method for compatibility)"""
        # Not needed for PDF generation, but kept for compatibility
        pass
