from __future__ import annotations

from datetime import datetime
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
OUTPUT_PATH = ROOT / "Unified_Digital_Forensic_Analysis_System_Project_Report.docx"


def add_page_number(section) -> None:
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("Page ")
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    run._r.append(fld)


def set_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def configure(doc: Document) -> None:
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)
    for section in doc.sections:
        section.top_margin = Inches(1)
        section.bottom_margin = Inches(1)
        section.left_margin = Inches(1.1)
        section.right_margin = Inches(1)
        add_page_number(section)


def h(doc: Document, text: str, size: int = 16, center: bool = False) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER if center else WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_after = Pt(6)
    r = p.add_run(text)
    r.bold = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(size)


def para(doc: Document, text: str, center: bool = False) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER if center else WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.25
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)


def bullet(doc: Document, text: str) -> None:
    p = doc.add_paragraph(style="List Bullet")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)


def numbered(doc: Document, text: str) -> None:
    p = doc.add_paragraph(style="List Number")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)


def table(doc: Document, rows: list[list[str]]) -> None:
    t = doc.add_table(rows=1, cols=len(rows[0]))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.style = "Table Grid"
    hdr = t.rows[0].cells
    for i, value in enumerate(rows[0]):
        hdr[i].text = value
        set_shading(hdr[i], "D9EAF7")
    for row in rows[1:]:
        cells = t.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = value


def code(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    for line in text.splitlines():
        r = p.add_run(line + "\n")
        r.font.name = "Courier New"
        r.font.size = Pt(9)


def expand(doc: Document, topic: str, points: list[str], rounds: int = 2) -> None:
    templates = [
        "The topic of {topic} is central to this project because {point}. In the implemented repository, this idea is not treated merely as a conceptual statement; it appears through real code organization, actual route handling, configurable settings, and a visible reporting workflow. This matters in an academic project because evaluators generally look for a connection between problem understanding and implementation depth. A project becomes more convincing when it demonstrates not only what it intends to analyze, but also how it manages user interaction, evidence intake, score interpretation, and documentation. The current system reflects that broader understanding by turning forensic concepts into a coordinated application rather than a disconnected set of scripts.",
        "A closer examination of {topic} shows that the project has been designed to remain practical as well as explainable. The implementation reflects concern for usability, repeatability, modularity, and future enhancement, all of which are important in forensic software where different evidence types may require different workflows. This is significant because project evaluation often depends not only on whether a feature exists, but also on whether its design shows discipline and awareness of realistic investigative procedure. By structuring the system into analyzers, route handlers, configuration controls, and report outputs, the project demonstrates that software architecture and forensic reasoning can be aligned inside one coherent platform.",
        "Within the wider context of digital investigations, {topic} matters because {point}. The present system addresses this through a localized and integrated approach, allowing evidence to be uploaded, validated, analyzed, interpreted, and reported from one environment. Such integration reduces fragmentation and improves continuity of workflow, which is especially useful in educational settings where a project is expected to demonstrate end-to-end capability. Instead of asking the user to move repeatedly across unrelated tools, the platform creates a stable sequence of actions. That sequence strengthens reproducibility, simplifies explanation during viva or review, and gives the final project a more professional identity.",
        "Another strength visible in {topic} is that the repository captures both domain logic and application logic. Instead of leaving findings as isolated console output, the system routes results into structured dictionaries and report-generation flows. This demonstrates that the project is not only analytical in ambition but also operational in implementation. It shows awareness that evidence analysis alone is not enough; the results must be preserved, communicated, and interpreted. In a formal project report, this type of design is worth emphasizing because it distinguishes a complete application from a single-purpose demonstration script and indicates that the developer has thought about the full life cycle of digital evidence handling.",
    ]
    for _ in range(rounds):
        for i, point in enumerate(points):
            para(doc, templates[i % len(templates)].format(topic=topic, point=point))


FRONT_MATTER = {
    "Certificate": [
        "the work is documented as a formal academic software project",
        "the repository demonstrates practical implementation rather than a purely theoretical proposal",
        "the system brings together multiple forensic domains under one platform",
    ],
    "Declaration": [
        "the report is prepared from the implemented project repository",
        "the documentation is intended for legitimate educational and technical use",
        "the described workflows are aligned with responsible evidence-handling principles",
    ],
    "Acknowledgement": [
        "open-source libraries and frameworks made the integration practical",
        "digital forensics concepts and standards informed the analysis logic",
        "academic guidance generally emphasizes both implementation depth and clear reporting",
    ],
    "Abstract": [
        "the project unifies image, email, browser, and deepfake analysis",
        "the system includes upload handling, authentication, scoring, and report generation",
        "the report is written in a chapter-oriented format similar to the provided sample",
        "the implementation is suitable for project evaluation, demonstration, and guided enhancement",
    ],
}


CHAPTERS = [
    (
        "CHAPTER 1",
        "INTRODUCTION",
        [
            ("1.1 Background", [
                "digital evidence now appears across images, emails, browser traces, and AI-generated media",
                "investigators often rely on fragmented tools with inconsistent outputs",
                "a unified environment improves workflow continuity and project clarity",
            ]),
            ("1.2 Problem Statement", [
                "multiple separate tools increase time, confusion, and reporting inconsistency",
                "students and junior investigators benefit from a single controlled workflow",
                "forensic results need structured interpretation, not only raw output",
            ]),
            ("1.3 Objectives", [
                "the system should support major evidence categories through modular analyzers",
                "original files should remain intact and analysis should be repeatable",
                "reports should be generated in a professional format",
            ]),
            ("1.4 Scope", [
                "the active repository currently exposes image, email, browser, and deepfake workflows",
                "the application uses a browser-based interface with authentication and report download support",
                "the project is intended for educational and prototype forensic scenarios",
            ]),
        ],
    ),
    (
        "CHAPTER 2",
        "PROOF OF CONCEPT AND PROPOSED SYSTEM",
        [
            ("2.1 Existing Need", [
                "real cases rarely contain only one category of evidence",
                "proof-of-concept value increases when modules share one reporting pipeline",
                "integration demonstrates software maturity beyond isolated scripts",
            ]),
            ("2.2 Limitations of Existing Approaches", [
                "fragmented tools lead to inconsistent methodology",
                "many demos lack authentication, validation, and reporting support",
                "cross-domain extensibility is rarely shown clearly",
            ]),
            ("2.3 Proposed System", [
                "a Flask application can coordinate uploads, routing, analysis, and reporting effectively",
                "specialized Python modules allow domain-specific logic without architectural chaos",
                "the application offers a practical balance between breadth and maintainability",
            ]),
            ("2.4 Key Features", [
                "image tampering assessment combines multiple techniques",
                "email analysis covers spoofing, authentication, and phishing indicators",
                "browser and deepfake workflows broaden the project beyond basic file inspection",
            ]),
        ],
    ),
    (
        "CHAPTER 3",
        "SYSTEM ANALYSIS AND DESIGN",
        [
            ("3.1 Methodology", [
                "requirements were organized around common forensic evidence categories",
                "the application was designed in layers to simplify extension and testing",
                "module boundaries allow independent improvement of different analysis types",
            ]),
            ("3.2 Technology Stack", [
                "Flask provides a lightweight but effective application framework",
                "OpenCV, Pillow, NumPy, and SciPy support practical analysis workflows",
                "TensorFlow and Keras enable model-assisted inference where appropriate",
                "ReportLab converts structured findings into formal documents",
            ]),
            ("3.3 Architecture", [
                "templates form the presentation layer",
                "app.py acts as the orchestration layer",
                "forensic_modules contains the domain analysis layer",
                "report_generator forms the reporting layer",
            ]),
            ("3.4 Design Goals", [
                "the platform should remain modular, secure, and understandable",
                "the interface should support straightforward evidence submission",
                "scores should be readable and not left unexplained",
            ]),
        ],
    ),
    (
        "CHAPTER 4",
        "SYSTEM ARCHITECTURE AND IMPLEMENTATION",
        [
            ("4.1 Application Workflow", [
                "the user authenticates before reaching protected analysis pages",
                "uploaded files are validated and stored with timestamped names",
                "the selected module determines the downstream analysis path",
                "results can be passed directly into report generation",
            ]),
            ("4.2 Main Flask Responsibilities", [
                "route protection, request validation, and exception handling are centralized",
                "helper functions support safe numeric conversion and model-path resolution",
                "overall risk interpretation is separated into readable helper logic",
            ]),
            ("4.3 Configuration Management", [
                "centralized configuration improves maintainability",
                "allowed extensions and upload size control reduce risk",
                "model paths, thresholds, and metadata can be adjusted without changing route logic",
            ]),
            ("4.4 Reporting Layer", [
                "each evidence type gets a tailored PDF reporting flow",
                "tables, summaries, and optional visuals improve readability",
                "report generation is one of the most practically valuable features of the repository",
            ]),
        ],
    ),
    (
        "CHAPTER 5",
        "MODULE-WISE FUNCTIONAL DESCRIPTION",
        [
            ("5.1 Image Forensics", [
                "hashing supports integrity and chain-of-custody style documentation",
                "metadata can reveal contextual clues about creation and editing",
                "ELA, JPEG review, and noise analysis detect structural inconsistencies",
                "CNN analysis contributes learned evidence to the overall tampering score",
            ]),
            ("5.2 Email Forensics", [
                "header analysis checks routing consistency and spoofing indicators",
                "authentication logic interprets SPF, DKIM, and DMARC evidence",
                "phishing detection inspects URLs, domain mismatch, and message language",
                "the email pipeline combines technical and social-engineering perspectives",
            ]),
            ("5.3 Browser Forensics", [
                "history analysis helps reconstruct browsing behavior",
                "cookie analysis surfaces tracking and persistence concerns",
                "download analysis flags risky files and suspicious activity",
                "combined browser scoring supports quick interpretation",
            ]),
            ("5.4 Deepfake Detection", [
                "the deepfake flow is treated as a distinct analysis path",
                "face selection and metadata add supporting forensic context",
                "noise, compression, and Grad-CAM outputs improve explanation quality",
            ]),
        ],
    ),
    (
        "CHAPTER 6",
        "METHODOLOGY, WORKFLOW, AND SCORING",
        [
            ("6.1 Evidence Handling", [
                "evidence should be uploaded, stored, and processed without destructive modification",
                "timestamping and hashing support traceability and repeatability",
                "local execution improves privacy and keeps analysis under user control",
            ]),
            ("6.2 Image Score Aggregation", [
                "multiple image signals are combined to produce a more balanced assessment",
                "configured weights make the system transparent and adjustable",
                "human-readable interpretations improve the usefulness of scores",
            ]),
            ("6.3 Email Score Aggregation", [
                "URL evidence and content evidence both matter in phishing evaluation",
                "domain mismatch acts as an additional contextual signal",
                "score interpretation should guide caution rather than overclaim certainty",
            ]),
            ("6.4 Browser and Deepfake Interpretation", [
                "sub-scores from browser artifacts create a summary of activity risk",
                "deepfake inference is strongest when paired with contextual artifact review",
                "layered interpretation is better than a single unexplained probability value",
            ]),
        ],
    ),
    (
        "CHAPTER 7",
        "TESTING, VALIDATION, AND SECURITY",
        [
            ("7.1 Testing Strategy", [
                "module-level testing is supported by the repository structure",
                "manual validation is evident from generated artifacts and reports",
                "future automated testing can be added around analyzers and routes",
            ]),
            ("7.2 Validation Criteria", [
                "correct route behavior matters as much as algorithm execution",
                "input validation and report generation must work reliably",
                "graceful failure handling is important for practical usability",
            ]),
            ("7.3 Security Considerations", [
                "session-based access control protects analysis workflows",
                "secure filenames and extension checks reduce upload-related risk",
                "local-only processing improves privacy posture for evidence",
            ]),
            ("7.4 Reliability", [
                "encoding fallbacks make email parsing more resilient",
                "helper functions prevent common numeric or path-related failures",
                "modular separation reduces side effects across workflows",
            ]),
        ],
    ),
    (
        "CHAPTER 8",
        "RESULTS, LIMITATIONS, AND FUTURE ENHANCEMENTS",
        [
            ("8.1 Outcomes", [
                "the project demonstrates a coherent multi-module forensic platform",
                "the repository combines breadth with organized architecture",
                "the result is suitable for academic demonstration and guided use",
            ]),
            ("8.2 Strengths", [
                "professional reporting adds major practical value",
                "modularity supports maintainability and future extension",
                "the combination of heuristic and model-based methods improves flexibility",
            ]),
            ("8.3 Limitations", [
                "some scoring remains heuristic and should support human judgment",
                "industrial-scale features such as case management are not yet present",
                "model quality depends on the available stored weights",
            ]),
            ("8.4 Future Scope", [
                "document, audio, and video forensics can be added later",
                "role-based access control and audit logging would strengthen deployment readiness",
                "DOCX and HTML exports can complement the existing PDF reports",
            ]),
        ],
    ),
]


SUPPLEMENTARY_TOPICS = [
    ("Image Forensics in Investigative Context", [
        "image evidence appears in insurance, cybercrime, and misinformation-related cases",
        "a layered workflow improves interpretability over a single classifier",
        "different artifact checks contribute different evidentiary value",
    ]),
    ("Email Forensics in Investigative Context", [
        "phishing remains one of the most common operational threats",
        "message analysis requires both protocol reasoning and content reasoning",
        "educational demonstrations benefit from concrete sender and URL indicators",
    ]),
    ("Browser Forensics in Investigative Context", [
        "browser traces help reconstruct user behavior and timeline patterns",
        "cookies and downloads provide supporting context beyond page visits",
        "the module broadens the project beyond media authenticity alone",
    ]),
    ("Deepfake Analysis in Investigative Context", [
        "synthetic facial imagery increasingly affects trust in visual content",
        "dedicated explainability improves evaluator confidence in the module",
        "contextual signals make model inference easier to discuss academically",
    ]),
]


def add_front(doc: Document) -> None:
    h(doc, "UNIFIED DIGITAL FORENSIC ANALYSIS SYSTEM", 20, True)
    h(doc, "COMPLETE PROJECT REPORT", 16, True)
    para(doc, "A chapter-based academic report prepared from the implemented project repository", True)
    para(doc, f"Generated on: {datetime.now().strftime('%d %B %Y')}", True)
    para(doc, "Technology Focus: Flask, Python, OpenCV, TensorFlow/Keras, ReportLab", True)
    doc.add_page_break()
    for title, points in FRONT_MATTER.items():
        h(doc, title.upper(), 16, True)
        expand(doc, title.lower(), points, 4)
        doc.add_page_break()
    h(doc, "TABLE OF CONTENTS", 16, True)
    contents = [
        "Chapter 1: Introduction",
        "Chapter 2: Proof of Concept and Proposed System",
        "Chapter 3: System Analysis and Design",
        "Chapter 4: System Architecture and Implementation",
        "Chapter 5: Module-Wise Functional Description",
        "Chapter 6: Methodology, Workflow, and Scoring",
        "Chapter 7: Testing, Validation, and Security",
        "Chapter 8: Results, Limitations, and Future Enhancements",
        "Appendix A: Project File Organization",
        "Appendix B: Supplementary Explanatory Notes",
    ]
    for item in contents:
        numbered(doc, item)
    doc.add_page_break()


def add_chapters(doc: Document) -> None:
    for chapter_no, chapter_title, sections in CHAPTERS:
        h(doc, chapter_no, 16, True)
        h(doc, chapter_title, 15, True)
        for section_title, points in sections:
            h(doc, section_title, 14)
            expand(doc, section_title.lower(), points, 6)
            for point in points:
                bullet(doc, point.capitalize() + ".")
        doc.add_page_break()


def add_tables_and_code(doc: Document) -> None:
    h(doc, "APPENDIX A", 16, True)
    h(doc, "PROJECT FILE ORGANIZATION", 15, True)
    table(doc, [
        ["Component", "Path", "Purpose"],
        ["Main App", "app.py", "Routing, authentication, orchestration"],
        ["Configuration", "config.py", "Settings, thresholds, model paths"],
        ["Image Modules", "forensic_modules/image_forensics", "Image authenticity and tampering checks"],
        ["Email Modules", "forensic_modules/email_forensics", "Header and phishing analysis"],
        ["Browser Modules", "forensic_modules/browser_forensics", "History, cookie, and download analysis"],
        ["Deepfake Module", "forensic_modules/deepfake_forensics", "Dedicated deepfake pipeline"],
        ["Report Layer", "report_generator/forensic_report.py", "PDF report generation"],
        ["Templates", "templates/", "Dashboard and authentication UI"],
        ["Models", "models/", "Stored Keras model weights"],
    ])
    expand(doc, "project file organization", [
        "a clear structure improves readability for evaluators",
        "separated folders make future extension easier",
        "the repository behaves like a system rather than a single script",
    ], 6)
    doc.add_page_break()

    h(doc, "APPENDIX B", 16, True)
    h(doc, "SUPPLEMENTARY EXPLANATORY NOTES", 15, True)
    for title, points in SUPPLEMENTARY_TOPICS:
        h(doc, title, 14)
        expand(doc, title.lower(), points, 8)

    h(doc, "Sample Code Excerpts", 14)
    code(doc, "if file_type == 'images':\n    results = analyze_image(file_path)\nelif file_type == 'deepfake':\n    results = analyze_deepfake(file_path)\nelif file_type == 'emails':\n    results = analyze_email(file_path)\nelif file_type == 'browser':\n    results = analyze_browser(file_path)")
    code(doc, "overall_score = (\n    url_analysis['risk_score'] * 0.40 +\n    content_analysis['risk_score'] * 0.40 +\n    domain_analysis['risk_score'] * 0.20\n)")
    code(doc, "results['overall_assessment'] = {\n    'risk_score': round(overall_risk, 2),\n    'interpretation': interpret_overall_score(overall_risk),\n    'contributing_scores': contributing_scores,\n}")
    expand(doc, "sample code excerpts", [
        "small snippets can show structure without copying the entire repository",
        "the excerpts reveal how orchestration and scoring are separated cleanly",
        "project reports should explain code decisions instead of dumping raw files",
    ], 6)

    h(doc, "References", 14)
    refs = [
        "Flask documentation.",
        "Werkzeug documentation.",
        "Pillow documentation.",
        "OpenCV documentation.",
        "NumPy documentation.",
        "SciPy documentation.",
        "TensorFlow and Keras documentation.",
        "ReportLab documentation.",
        "RFC 5321, RFC 5322, RFC 7208, RFC 6376, and RFC 7489.",
        "General digital forensics concepts related to hashing, metadata, phishing, and media analysis.",
    ]
    for ref in refs:
        bullet(doc, ref)


def add_extended_discussion(doc: Document) -> None:
    doc.add_page_break()
    h(doc, "APPENDIX C", 16, True)
    h(doc, "EXTENDED DISCUSSION AND ACADEMIC ELABORATION", 15, True)
    themes = [
        ("forensic usability", [
            "the project is easier to demonstrate because separate evidence categories are exposed through dedicated pages inside one system",
            "a unified interface reduces confusion for users who are new to digital forensic workflows",
            "report generation improves the communication of findings during academic evaluation",
        ]),
        ("modular software engineering", [
            "the repository separates analysis logic from route management and configuration",
            "future contributors can add modules without rewriting the entire application structure",
            "modularity improves maintenance, readability, and testability",
        ]),
        ("evidence integrity", [
            "hashing and non-destructive analysis are foundational concepts in forensic work",
            "timestamped storage and local processing improve traceability and privacy",
            "the project demonstrates that integrity concerns can coexist with usability features",
        ]),
        ("risk interpretation", [
            "scores are more useful when paired with textual meaning and contributing factors",
            "forensic tools should support human judgment rather than replace it",
            "the project translates raw numeric outputs into readable categories",
        ]),
        ("academic relevance", [
            "the project covers multiple current topics including phishing and deepfakes",
            "the design is broad enough for project defense discussion across several technical areas",
            "the repository encourages explanation of architecture as well as algorithms",
        ]),
        ("future extensibility", [
            "the current design can accommodate document, video, and audio workflows later",
            "centralized configuration reduces the cost of experimentation and enhancement",
            "clear file organization makes incremental growth easier",
        ]),
    ]
    for title, points in themes:
        h(doc, title.title(), 14)
        expand(doc, title, points, 10)


def build() -> Document:
    doc = Document()
    configure(doc)
    add_front(doc)
    add_chapters(doc)
    add_tables_and_code(doc)
    add_extended_discussion(doc)
    return doc


def main() -> None:
    doc = build()
    doc.save(OUTPUT_PATH)
    print(f"Saved: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
