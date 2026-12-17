use pdfcraft_cos::{Algorithm, Document, NewEncryption, write_full};
use pdfcraft_organize as org;
use pdfcraft_render::{PageRenderer, RenderConfig, RenderRequest, RequestKind};
use serde_json::json;
use std::sync::Arc;
use wasm_bindgen::prelude::*;

type R<T> = Result<T, JsError>;
#[wasm_bindgen]
pub struct Pdf {
    doc: Document,
    renderer: Option<PageRenderer>,
    password: Option<String>,
}

impl Pdf {
    fn page(&mut self, page: usize, scale: f32, kind: RequestKind) -> R<pdfcraft_render::RenderedPage> {
        if page >= self.get_page_count()? || !scale.is_finite() || scale <= 0. {
            return Err(JsError::new("Invalid page or scale"));
        }
        if self.renderer.is_none() {
            self.renderer = Some(PageRenderer::new(
                Arc::new(self.save()?),
                RenderConfig { password: self.password.as_deref().map(Arc::from), ..Default::default() },
            ));
        }
        let result = self.renderer.as_mut().ok_or_else(|| JsError::new("Renderer unavailable"))?.render(RenderRequest {
            page,
            kind,
            scale,
            tile: None,
            tag: 0,
            preview: false,
        });
        if let Some(e) = &result.error {
            return Err(JsError::new(e));
        }
        Ok(result)
    }
}
#[wasm_bindgen]
impl Pdf {
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: Vec<u8>, password: Option<String>) -> R<Pdf> {
        let bytes = Arc::new(bytes);
        let doc = Document::open_with_password(bytes.clone(), password.as_deref())?;
        let renderer = Some(PageRenderer::new(bytes, RenderConfig { password: password.as_deref().map(Arc::from), ..Default::default() }));
        Ok(Self { doc, renderer, password })
    }
    #[wasm_bindgen(js_name=getPageCount)]
    pub fn get_page_count(&self) -> R<usize> {
        Ok(org::page_count(&self.doc)?)
    }
    #[wasm_bindgen(js_name=getMetadata)]
    pub fn metadata(&self) -> String {
        let info = |key| org::info(&self.doc, key);
        json!({"format":"PDF","title":info("Title"),"author":info("Author"),"subject":info("Subject"),"keywords":info("Keywords"),"creator":info("Creator"),"producer":info("Producer"),"creationDate":info("CreationDate"),"modificationDate":info("ModDate")}).to_string()
    }
    pub fn outline(&self) -> String {
        json!(
            org::bookmarks(&self.doc)
                .into_iter()
                .map(|b| json!({"depth":b.path.len(),"title":b.title,"open":b.open,"page":b.page}))
                .collect::<Vec<_>>()
        )
        .to_string()
    }
    pub fn dimensions(&self, page: usize) -> R<Vec<f64>> {
        let [x, y, r, t] = org::page_boxes(&self.doc)?.get(page).ok_or_else(|| JsError::new("Invalid page"))?[1];
        let mut size = vec![(r - x).abs(), (t - y).abs()];
        if org::page_rotation(&self.doc, page)? % 180 != 0 {
            size.reverse()
        }
        Ok(size)
    }
    #[wasm_bindgen(js_name=renderPageToPng)]
    pub fn png(&mut self, page: usize, scale: f32) -> R<Vec<u8>> {
        let p = self.page(page, scale, RequestKind::Pixels)?;
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, p.width, p.height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header()?.write_image_data(&p.rgba)?;
        Ok(out)
    }
    #[wasm_bindgen(js_name=extractText)]
    pub fn text(&mut self, page: usize) -> R<String> {
        Ok(self.page(page, 1., RequestKind::Text)?.text.as_ref().map(|t| t.plain_text()).unwrap_or_default())
    }
    pub fn save(&self) -> R<Vec<u8>> {
        Ok(write_full(&self.doc, &Default::default())?)
    }
    pub fn rotate(&mut self, page: usize, degrees: i32) -> R<()> {
        self.renderer = None;
        org::rotate_pages(&mut self.doc, &[page], degrees.into())?;
        Ok(())
    }
    pub fn delete(&mut self, pages: Vec<usize>) -> R<()> {
        self.renderer = None;
        org::delete_pages(&mut self.doc, &pages)?;
        Ok(())
    }
    pub fn merge(&mut self, bytes: Vec<u8>) -> R<()> {
        let other = Document::open(Arc::new(bytes))?;
        let at = self.get_page_count()?;
        self.renderer = None;
        org::import_pages(&mut self.doc, &other, &(0..org::page_count(&other)?).collect::<Vec<_>>(), at)?;
        Ok(())
    }
    pub fn reorder(&mut self, pages: Vec<usize>) -> R<()> {
        let mut order = (0..self.get_page_count()?).collect::<Vec<_>>();
        let mut sorted = pages.clone();
        sorted.sort_unstable();
        if sorted != order {
            return Err(JsError::new("Invalid permutation"));
        }
        self.renderer = None;
        for (i, page) in pages.into_iter().enumerate() {
            if let Some(j) = order.iter().position(|&p| p == page)
                && i != j
            {
                org::move_pages(&mut self.doc, &[j], i)?;
                order.remove(j);
                order.insert(i, page);
            }
        }
        Ok(())
    }
    pub fn split(&self, pages: Vec<usize>) -> R<Vec<u8>> {
        let mut dst = Document::new_empty();
        org::import_pages(&mut dst, &self.doc, &pages, 0)?;
        Ok(write_full(&dst, &Default::default())?)
    }
    pub fn optimize(&mut self) -> R<()> {
        self.renderer = None;
        pdfcraft_optimize::optimize(&mut self.doc, &Default::default())?;
        Ok(())
    }
    pub fn redact(&mut self) -> R<()> {
        self.renderer = None;
        pdfcraft_redact::apply(&mut self.doc, None)?;
        Ok(())
    }
    pub fn flatten(&mut self, comments: bool, fields: bool) -> R<()> {
        let pages = (0..self.get_page_count()?).collect::<Vec<_>>();
        self.renderer = None;
        pdfcraft_edit::flatten(&mut self.doc, &pages, comments, fields)?;
        Ok(())
    }
    pub fn encrypt(&mut self, password: String, owner: String) -> R<()> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|_| JsError::new("Randomness unavailable"))?;
        self.doc.set_encryption(&NewEncryption {
            algorithm: Algorithm::Aes256,
            user_password: &password,
            owner_password: &owner,
            permissions: -1,
            encrypt_metadata: true,
            seed,
        })?;
        self.password = Some(password);
        self.renderer = None;
        Ok(())
    }
}
