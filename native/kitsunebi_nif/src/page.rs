// SPDX-License-Identifier: AGPL-3.0-or-later
//! Разбор страницы для превью ссылки (Ш6в): метатеги и `<title>` — всё, что нужно карточке. Чужой
//! HTML разбирается потоково (lol_html): память не растёт с размером страницы, разметка любой
//! кривизны не роняет разбор.

use encoding_rs::Encoding;
use lol_html::{element, text, AsciiCompatibleEncoding, HtmlRewriter, Settings};
use std::cell::RefCell;

/// Значение тега не длиннее этого — заголовок и описание всё равно обрезаются потом.
const MAX_VALUE: usize = 4096;
const MAX_TAGS: usize = 256;

/// Пары «ключ — значение»: `meta` по `property`, `name` или `itemprop` (ключ — в нижнем регистре),
/// `title` — текст первого `<title>`. Кодировка — по метке (`utf-8`, `windows-1251`…); неизвестная —
/// UTF-8.
pub fn meta(html: &[u8], charset: &str) -> Vec<(String, String)> {
    let tags: RefCell<Vec<(String, String)>> = RefCell::new(Vec::new());
    let title: RefCell<Option<String>> = RefCell::new(None);
    let in_title = RefCell::new(false);
    let encoding = Encoding::for_label(charset.as_bytes())
        .and_then(|e| AsciiCompatibleEncoding::new(e))
        .unwrap_or_else(AsciiCompatibleEncoding::utf_8);

    {
        let mut rewriter = HtmlRewriter::new(
            Settings {
                element_content_handlers: vec![
                    element!("meta", |el| {
                        let key = el
                            .get_attribute("property")
                            .or_else(|| el.get_attribute("name"))
                            .or_else(|| el.get_attribute("itemprop"));
                        if let (Some(key), Some(value)) = (key, el.get_attribute("content")) {
                            let mut tags = tags.borrow_mut();
                            if tags.len() < MAX_TAGS {
                                tags.push((key.trim().to_lowercase(), clip(value.trim())));
                            }
                        }
                        Ok(())
                    }),
                    element!("title", |_el| {
                        if title.borrow().is_none() {
                            *in_title.borrow_mut() = true;
                            *title.borrow_mut() = Some(String::new());
                        }
                        Ok(())
                    }),
                    text!("title", |chunk| {
                        if *in_title.borrow() {
                            if let Some(t) = title.borrow_mut().as_mut() {
                                if t.len() < MAX_VALUE {
                                    t.push_str(chunk.as_str());
                                }
                            }
                            if chunk.last_in_text_node() {
                                *in_title.borrow_mut() = false;
                            }
                        }
                        Ok(())
                    }),
                ],
                encoding,
                ..Settings::new()
            },
            |_: &[u8]| {},
        );
        // Битая разметка — не повод отказаться от уже найденного.
        let _ = rewriter.write(html);
        let _ = rewriter.end();
    }

    let mut out = tags.into_inner();
    if let Some(t) = title.into_inner() {
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() {
            out.push(("title".to_string(), clip(&t)));
        }
    }
    out
}

fn clip(value: &str) -> String {
    if value.len() <= MAX_VALUE {
        return value.to_string();
    }
    let mut end = MAX_VALUE;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_meta_and_title_in_any_shape() {
        let html = br#"<html><head><TITLE>  Kitsu
          LAN </TITLE><meta property="og:title" content="OG"><META NAME="Description" content="d">
          <meta name=twitter:image content='https://x/i.png'><body><p>unclosed"#;
        let tags = meta(html, "utf-8");
        assert!(tags.contains(&("og:title".into(), "OG".into())));
        assert!(tags.contains(&("description".into(), "d".into())));
        assert!(tags.contains(&("twitter:image".into(), "https://x/i.png".into())));
        assert!(tags.contains(&("title".into(), "Kitsu LAN".into())));
    }

    #[test]
    fn decodes_windows_1251() {
        let (bytes, _, _) = encoding_rs::WINDOWS_1251.encode("<title>Привет</title>");
        assert_eq!(meta(&bytes, "windows-1251"), vec![("title".to_string(), "Привет".to_string())]);
    }
}
