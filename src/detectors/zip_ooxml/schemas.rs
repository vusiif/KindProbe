/// OOXML format schemas, content types, namespaces, and root tags.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OoxmlFormatKind {
    Docx,
    Docm,
    Xlsx,
    Xlsm,
    Xlsb,
    Pptx,
    Pptm,
    Vsdx,
    Vsdm,
}

impl OoxmlFormatKind {
    pub fn format_id(&self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Docm => "docm",
            Self::Xlsx => "xlsx",
            Self::Xlsm => "xlsm",
            Self::Xlsb => "xlsb",
            Self::Pptx => "pptx",
            Self::Pptm => "pptm",
            Self::Vsdx => "vsdx",
            Self::Vsdm => "vsdm",
        }
    }

    pub fn recommended_extension(&self) -> &'static str {
        self.format_id()
    }

    pub fn accepted_extensions(&self) -> &'static [&'static str] {
        match self {
            Self::Docx => &["docx", "dotx"],
            Self::Docm => &["docm", "dotm"],
            Self::Xlsx => &["xlsx", "xltx"],
            Self::Xlsm => &["xlsm", "xltm", "xlam"],
            Self::Xlsb => &["xlsb"],
            Self::Pptx => &["pptx", "potx", "ppsx"],
            Self::Pptm => &["pptm", "potm", "ppsm", "ppam"],
            Self::Vsdx => &["vsdx", "vstx", "vssx"],
            Self::Vsdm => &["vsdm", "vstm", "vssm"],
        }
    }

    pub fn evidence_code(&self) -> &'static str {
        match self {
            Self::Docx => "ooxml.word_main_part",
            Self::Docm => "ooxml.word_macro_main_part",
            Self::Xlsx => "ooxml.spreadsheet_main_part",
            Self::Xlsm => "ooxml.spreadsheet_macro_main_part",
            Self::Xlsb => "ooxml.spreadsheet_binary_main_part",
            Self::Pptx => "ooxml.presentation_main_part",
            Self::Pptm => "ooxml.presentation_macro_main_part",
            Self::Vsdx => "ooxml.visio_main_part",
            Self::Vsdm => "ooxml.visio_macro_main_part",
        }
    }

    pub fn is_binary_biff12(&self) -> bool {
        matches!(self, Self::Xlsb)
    }

    pub fn expected_root_local(&self) -> &'static [u8] {
        match self {
            Self::Docx | Self::Docm => b"document",
            Self::Xlsx | Self::Xlsm | Self::Xlsb => b"workbook",
            Self::Pptx | Self::Pptm => b"presentation",
            Self::Vsdx | Self::Vsdm => b"VisioDocument",
        }
    }

    pub fn matches_namespace(&self, ns: &[u8]) -> bool {
        match self {
            Self::Docx | Self::Docm => {
                ns == b"http://schemas.openxmlformats.org/wordprocessingml/2006/main"
                    || ns == b"http://purl.oclc.org/ooxml/wordprocessingml/main"
            }
            Self::Xlsx | Self::Xlsm => {
                ns == b"http://schemas.openxmlformats.org/spreadsheetml/2006/main"
                    || ns == b"http://purl.oclc.org/ooxml/spreadsheetml/main"
            }
            Self::Xlsb => false,
            Self::Pptx | Self::Pptm => {
                ns == b"http://schemas.openxmlformats.org/presentationml/2006/main"
                    || ns == b"http://purl.oclc.org/ooxml/presentationml/main"
            }
            Self::Vsdx | Self::Vsdm => ns == b"http://schemas.microsoft.com/office/visio/2012/main",
        }
    }
}

pub fn classify_ooxml_content_type(ct: &str) -> Option<OoxmlFormatKind> {
    match ct {
        // Word processing
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml" => {
            Some(OoxmlFormatKind::Docx)
        }
        "application/vnd.ms-word.document.macroEnabled.main+xml"
        | "application/vnd.ms-word.template.macroEnabledTemplate.main+xml" => {
            Some(OoxmlFormatKind::Docm)
        }

        // Spreadsheet
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml" => {
            Some(OoxmlFormatKind::Xlsx)
        }
        "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
        | "application/vnd.ms-excel.template.macroEnabled.main+xml"
        | "application/vnd.ms-excel.addin.macroEnabled.main+xml" => Some(OoxmlFormatKind::Xlsm),
        "application/vnd.ms-excel.sheet.binary.macroEnabled.main" => Some(OoxmlFormatKind::Xlsb),

        // Presentation
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        | "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml"
        | "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml" => {
            Some(OoxmlFormatKind::Pptx)
        }
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"
        | "application/vnd.ms-powerpoint.template.macroEnabled.main+xml"
        | "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml"
        | "application/vnd.ms-powerpoint.addin.macroEnabled.main+xml" => {
            Some(OoxmlFormatKind::Pptm)
        }

        // Visio
        "application/vnd.ms-visio.drawing.main+xml"
        | "application/vnd.ms-visio.template.main+xml"
        | "application/vnd.ms-visio.stencil.main+xml" => Some(OoxmlFormatKind::Vsdx),
        "application/vnd.ms-visio.drawing.macroEnabled.main+xml"
        | "application/vnd.ms-visio.template.macroEnabled.main+xml"
        | "application/vnd.ms-visio.stencil.macroEnabled.main+xml" => Some(OoxmlFormatKind::Vsdm),

        _ => None,
    }
}
