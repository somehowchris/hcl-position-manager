//! Asserts, over the Vocs build output, the guarantees that make the docs theme native. Vocs fails
//! silently on each of them: a missing `_root.css` yields no stylesheet and no error (`userStyles`
//! exports `undefined`), and a renamed `showAskAi` or `data-v-*` hook simply stops matching.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Path prefix, relative to `dist/public`, of the hashed asset Vite builds from `_root.css`.
const ROOT_CSS_PREFIX: &str = "assets/_root-";

/// One built HTML page: its path relative to `dist/public` and its markup.
struct BuiltPage {
    rel: String,
    html: String,
}

/// Checks every built page and the theme asset; returns a summary for the PASS line.
pub(super) fn assert_built_site(dist_public: &Path) -> Result<String, String> {
    let mut pages = Vec::new();
    collect_pages(dist_public, dist_public, &mut pages)?;
    if pages.is_empty() {
        return Err(format!(
            "docs theme contract: no HTML pages under {}",
            dist_public.display()
        ));
    }
    pages.sort_by(|a, b| a.rel.cmp(&b.rel));

    let mut violations = Vec::new();
    let mut assets: BTreeSet<String> = BTreeSet::new();
    for page in &pages {
        violations.extend(page_violations(page, &mut assets));
    }
    let linked: Vec<&String> = assets.iter().collect();
    match linked.as_slice() {
        [asset] => match fs::read_to_string(dist_public.join(asset.as_str())) {
            Ok(css) => {
                violations.extend(
                    root_css_violations(&css)
                        .into_iter()
                        .map(|v| format!("{asset}: {v}")),
                );
                violations.extend(missing_hooks(&css, &pages));
            }
            Err(e) => violations.push(format!(
                "{asset}: linked from the pages but unreadable: {e}"
            )),
        },
        [] => {}
        several => violations.push(format!(
            "pages link {} different `_root` stylesheets ({several:?}); Vite builds one",
            several.len()
        )),
    }

    if violations.is_empty() {
        Ok(format!("{} pages, theme contract held", pages.len()))
    } else {
        Err(format!(
            "docs theme contract failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

/// Every `.html` file under `dir`, except rustdoc's pages and our generated rustdoc index.
fn collect_pages(root: &Path, dir: &Path, out: &mut Vec<BuiltPage>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            if rel != "rustdoc" {
                collect_pages(root, &path, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "html") {
            let html = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            out.push(BuiltPage { rel, html });
        }
    }
    Ok(())
}

/// A page's own violations; records the theme asset it links in `assets`.
fn page_violations(page: &BuiltPage, assets: &mut BTreeSet<String>) -> Vec<String> {
    let mut violations = Vec::new();
    let linked: BTreeSet<&str> = root_stylesheet_hrefs(&page.html)
        .into_iter()
        .filter_map(|href| href.find(ROOT_CSS_PREFIX).and_then(|idx| href.get(idx..)))
        .collect();
    match linked.len() {
        0 => violations.push(format!(
            "{}: no `{ROOT_CSS_PREFIX}*.css` stylesheet (is docs/pages/_root.css missing?)",
            page.rel
        )),
        1 => assets.extend(linked.iter().map(|asset| (*asset).to_owned())),
        _ => violations.push(format!(
            "{}: links several `_root` stylesheets: {linked:?}",
            page.rel
        )),
    }
    if page.html.contains("<style") {
        violations.push(format!(
            "{}: has a `<style>` element; the theme ships only as the `_root` asset",
            page.rel
        ));
    }
    if page.html.contains("data-v-ask-ai-container") {
        violations.push(format!(
            "{}: renders Ask AI; every page must set `showAskAi: false`",
            page.rel
        ));
    }
    violations
}

/// The double-quoted value of `name` in one tag.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!(" {name}=\"");
    let start = tag.find(&needle)?.saturating_add(needle.len());
    let rest = tag.get(start..)?;
    rest.get(..rest.find('"')?)
}

/// The `href` of every `<link rel="stylesheet">` that points at the `_root` asset.
fn root_stylesheet_hrefs(html: &str) -> BTreeSet<&str> {
    html.match_indices("<link")
        .filter_map(|(idx, _)| {
            let rest = html.get(idx..)?;
            let tag = rest.get(..rest.find('>')?)?;
            let stylesheet = attribute(tag, "rel").is_some_and(|rel| {
                rel.split_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("stylesheet"))
            });
            let href = attribute(tag, "href")?;
            (stylesheet && href.contains(ROOT_CSS_PREFIX)).then_some(href)
        })
        .collect()
}

/// Every `data-v` or `data-v-…` attribute name inside an attribute selector of `css`.
fn data_v_attributes(css: &str) -> BTreeSet<&str> {
    css.match_indices('[')
        .filter_map(|(idx, _)| {
            let rest = css.get(idx.saturating_add(1)..)?;
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(rest.len());
            let name = rest.get(..end)?;
            (name == "data-v" || name.starts_with("data-v-")).then_some(name)
        })
        .collect()
}

/// The built theme asset's own checks.
fn root_css_violations(css: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (needle, why) in [
        (
            "!important",
            "Vocs rules are layered, so plain rules win without it",
        ),
        ("-gradient(", "the docs use no gradients"),
        (
            "@import",
            "the generated palette must be inlined by the bundler",
        ),
        ("@layer", "the theme must stay unlayered"),
    ] {
        if css.contains(needle) {
            violations.push(format!("contains `{needle}` ({why})"));
        }
    }
    for token in ["--gl-glacier", "--gl-cta-bg"] {
        if !css.contains(token) {
            violations.push(format!(
                "lacks `{token}`, so the generated Glacier Ledger palette was not inlined"
            ));
        }
    }
    violations
}

/// Every `data-v-*` hook the theme names that no page renders.
fn missing_hooks(css: &str, pages: &[BuiltPage]) -> Vec<String> {
    data_v_attributes(css)
        .into_iter()
        .filter(|name| {
            let needle = format!(" {name}=");
            !pages.iter().any(|page| page.html.contains(&needle))
        })
        .map(|name| {
            format!("`[{name}]` in the theme matches no element on any page (renamed by Vocs?)")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        BuiltPage, data_v_attributes, missing_hooks, page_violations, root_css_violations,
        root_stylesheet_hrefs,
    };

    const HEAD: &str = "<head><link rel=\"preload\" href=\"/base/assets/_root-a1.css\" as=\"style\"/>\
        <link rel=\"stylesheet\" href=\"/base/assets/index-b2.css\"/>\
        <link rel=\"stylesheet\" href=\"/base/assets/_root-a1.css\"/></head>";

    fn page(html: &str) -> BuiltPage {
        BuiltPage {
            rel: String::from("guides/x/index.html"),
            html: html.to_owned(),
        }
    }

    #[test]
    fn finds_root_stylesheet_hrefs_and_ignores_preload() {
        let hrefs = root_stylesheet_hrefs(HEAD);
        assert_eq!(
            hrefs.into_iter().collect::<Vec<_>>(),
            ["/base/assets/_root-a1.css"],
            "only the stylesheet link to the _root asset"
        );
        let mut assets = BTreeSet::new();
        assert!(
            page_violations(&page(HEAD), &mut assets).is_empty(),
            "a page with the link and nothing else passes"
        );
        assert_eq!(
            assets.into_iter().collect::<Vec<_>>(),
            ["assets/_root-a1.css"],
            "the asset path under dist/public"
        );
        let mut assets = BTreeSet::new();
        let bad = page("<head><style>a{}</style></head><div data-v-ask-ai-container=\"\"></div>");
        assert_eq!(
            page_violations(&bad, &mut assets).len(),
            3,
            "no link, an inline style and Ask AI are three violations"
        );
    }

    #[test]
    fn collects_data_v_attributes_from_minified_css() {
        let css = "[data-v-sidebar-curtain],[data-v-sidebar-footer-curtain]{ display: none }\
            [data-v-sidebar-item][data-active]{font-weight:500}\
            article[data-v-content]>h2[data-v]{padding-top:0}\
            article[data-v-content] :not(pre)>code[data-v]:not(div[data-v-content] *){white-space:nowrap}";
        assert_eq!(
            data_v_attributes(css).into_iter().collect::<Vec<_>>(),
            [
                "data-v",
                "data-v-content",
                "data-v-sidebar-curtain",
                "data-v-sidebar-footer-curtain",
                "data-v-sidebar-item"
            ],
            "every data-v hook once, other attributes ignored"
        );
    }

    #[test]
    fn root_css_violations_flag_important_gradient_import_and_layer() {
        let ok = ":root{--gl-glacier:red;--gl-cta-bg:var(--gl-glacier)}";
        assert!(root_css_violations(ok).is_empty(), "a clean asset passes");
        for bad in [
            "a{color:red!important}",
            "a{background:linear-gradient(red,blue)}",
            "@import 'x.css';",
            "@layer x{a{color:red}}",
        ] {
            assert_eq!(
                root_css_violations(&format!("{ok}{bad}")).len(),
                1,
                "`{bad}` is one violation"
            );
        }
        assert_eq!(
            root_css_violations("a{color:red}").len(),
            2,
            "a missing palette is reported for both tokens"
        );
    }

    #[test]
    fn missing_hook_is_reported() {
        let css = "[data-v-pagination] a{ padding: 0 }[data-v-content] p{max-width:68ch}";
        let pages = [page("<article data-v-content=\"\"><p>x</p></article>")];
        let missing = missing_hooks(css, &pages);
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(
            missing
                .first()
                .is_some_and(|m| m.contains("[data-v-pagination]")),
            "{missing:?}"
        );
    }
}
