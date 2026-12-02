//! Static files, compiled into the binary.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

const FILES: &[(&str, &str, &[u8])] = &[
    ("bundle.css", "text/css; charset=utf-8", include_bytes!("../assets/bundle.css")),
    ("kq.css", "text/css; charset=utf-8", include_bytes!("../assets/kq.css")),
    ("fleet.css", "text/css; charset=utf-8", include_bytes!("../assets/fleet.css")),
    ("favicon.svg", "image/svg+xml", include_bytes!("../assets/favicon.svg")),
    ("fonts/Inter-SemiBold.woff2", "font/woff2", include_bytes!("../assets/fonts/Inter-SemiBold.woff2")),
    ("fonts/JetBrainsMono-Medium.woff2", "font/woff2", include_bytes!("../assets/fonts/JetBrainsMono-Medium.woff2")),
    ("fonts/NotoNaskhArabic-Bold.ttf", "font/ttf", include_bytes!("../assets/fonts/NotoNaskhArabic-Bold.ttf")),
];

// Bahij TheSansArabic, when the build had the licensed files (see build.rs).
include!(concat!(env!("OUT_DIR"), "/licensed_fonts.rs"));

fn file(name: &str) -> Response {
    let found = FILES
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, mime, bytes)| (*mime, *bytes))
        .or_else(|| LICENSED_FONTS.iter().find(|(n, _)| *n == name).map(|(_, bytes)| ("font/woff2", *bytes)));
    match found {
        Some((mime, bytes)) => ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "public, max-age=3600")], bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve(Path(name): Path<String>) -> Response {
    file(&name)
}

pub async fn favicon() -> Response {
    file("favicon.svg")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn licensed_fonts_are_served_only_when_built_in() {
        let status = file("fonts/licensed/BahijTheSansArabic-Plain.woff2").status();
        let expected = if LICENSED_FONTS.is_empty() { StatusCode::NOT_FOUND } else { StatusCode::OK };
        assert_eq!(status, expected);
        assert_eq!(file("fonts/licensed/../kq.css").status(), StatusCode::NOT_FOUND);
    }
}
