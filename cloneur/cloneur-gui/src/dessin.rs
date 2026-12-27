//! Dessins : barres de partitions (plan avant/après, mini-barres des disques) et
//! carte des secteurs pendant la copie.

use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, Sense, Shape, Stroke, Ui, Vec2};
use executor::proto::{LayoutView, PartView, PlanView};
use executor::texte::human;

/// Une couleur par rôle — la même en haut (source) et en bas (cible).
pub fn couleur(role: &str) -> Color32 {
    match role {
        "esp" => Color32::from_rgb(29, 158, 117),
        "msr" => Color32::from_rgb(135, 135, 135),
        "reserve" => Color32::from_rgb(83, 74, 183),
        "windows" => Color32::from_rgb(127, 119, 221),
        "recuperation" => Color32::from_rgb(216, 90, 48),
        "donnees" => Color32::from_rgb(99, 153, 34),
        "swap" => Color32::from_rgb(186, 117, 23),
        _ => Color32::from_rgb(110, 110, 110),
    }
}

fn plus_fonce(c: Color32) -> Color32 {
    Color32::from_rgb((c.r() as f32 * 0.62) as u8, (c.g() as f32 * 0.62) as u8, (c.b() as f32 * 0.62) as u8)
}

fn libre(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode { Color32::from_gray(48) } else { Color32::from_gray(228) }
}

pub fn nom_court(p: &PartView) -> String {
    match p.role.as_str() {
        "windows" => "C:".into(),
        "recuperation" => "Récup.".into(),
        "esp" => "ESP".into(),
        "msr" => "MSR".into(),
        "reserve" => "Réservé".into(),
        _ => format!("#{}", p.index),
    }
}

/// Un segment de barre : une partition, ou de l'espace libre.
struct Seg<'a> {
    len: u64,
    part: Option<&'a PartView>,
}

fn segments(parts: &[PartView], total: u64) -> Vec<Seg<'_>> {
    let mut v: Vec<&PartView> = parts.iter().collect();
    v.sort_by_key(|p| p.start);
    let mut out = Vec::new();
    let mut cur = 0u64;
    let seuil = total / 200; // trous < 0,5 % ignorés (alignement, tables)
    for p in v {
        if p.start > cur + seuil {
            out.push(Seg { len: p.start - cur, part: None });
        }
        out.push(Seg { len: p.sectors, part: Some(p) });
        cur = p.start + p.sectors;
    }
    if total > cur + seuil {
        out.push(Seg { len: total - cur, part: None });
    }
    out
}

/// Largeurs en pixels : proportionnelles, avec un minimum pour les petites
/// partitions (prélevé sur les grandes) — l'échelle reste juste à quelques pixels près.
fn largeurs(segs: &[Seg], total_px: f32, min_px: f32) -> Vec<f32> {
    let total: u64 = segs.iter().map(|s| s.len).sum::<u64>().max(1);
    let mut w: Vec<f32> = segs.iter().map(|s| s.len as f32 / total as f32 * total_px).collect();
    let mut manque = 0.0;
    for (i, s) in segs.iter().enumerate() {
        if s.part.is_some() && w[i] < min_px {
            manque += min_px - w[i];
            w[i] = min_px;
        }
    }
    let grands: f32 = w.iter().filter(|&&x| x > min_px * 2.0).sum();
    if manque > 0.0 && grands > 0.0 {
        for x in w.iter_mut().filter(|x| **x > min_px * 2.0) {
            *x -= manque * *x / grands;
        }
    }
    w
}

fn infobulle(p: &PartView, ss: u64) -> String {
    let mut t = format!(
        "#{} {} — {}\n{}  (LBA {} … {})",
        p.index, p.role_label, p.fs, human(p.sectors * ss), p.start, p.start + p.sectors - 1
    );
    if let Some(u) = p.used_bytes {
        t += &format!("\n{} utilisés", human(u));
    }
    for (f, l) in [(p.bitlocker, "BitLocker"), (p.hibernated, "hiberné (démarrage rapide)"), (p.dirty, "marqué dirty"), (p.dechiffree, "BitLocker ouvert : copié en clair")] {
        if f {
            t += &format!("\n⚠ {l}");
        }
    }
    t
}

/// Dessine une barre ; renvoie la position x (début, fin) de chaque partition, par index.
fn barre(
    ui: &mut Ui,
    rect: Rect,
    parts: &[PartView],
    total: u64,
    ss: u64,
    id: &str,
    detail: bool,
) -> Vec<(u32, f32, f32)> {
    let segs = segments(parts, total);
    let w = largeurs(&segs, rect.width(), if detail { 20.0 } else { 6.0 });
    let painter = ui.painter_at(rect.expand(2.0));
    let mut x = rect.left();
    let mut pos = Vec::new();
    let mut petites = Vec::new();
    for (s, &wi) in segs.iter().zip(&w) {
        let r = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(wi.max(1.0), rect.height()));
        match s.part {
            None => {
                painter.rect_filled(r.shrink(0.5), 2.0, libre(ui));
                if detail && wi > 60.0 {
                    painter.text(r.center(), Align2::CENTER_CENTER, format!("libre {}", human(s.len * ss)),
                                 FontId::proportional(14.0), ui.visuals().weak_text_color());
                }
            }
            Some(p) => {
                let c = couleur(&p.role);
                painter.rect_filled(r.shrink(0.5), 2.0, c);
                if let Some(u) = p.used_bytes {
                    let fu = (u as f32 / (p.sectors * ss).max(1) as f32).clamp(0.0, 1.0);
                    let wu = (r.width() * fu).max(if u > 0 { 2.0 } else { 0.0 });
                    let ru = Rect::from_min_size(r.min, Vec2::new(wu, r.height())).shrink(0.5);
                    painter.rect_filled(ru, 2.0, plus_fonce(c));
                }
                let nom = format!("{} {}", nom_court(p), human(p.sectors * ss));
                let largeur_texte = nom.chars().count() as f32 * 7.0;
                if detail && largeur_texte + 12.0 < r.width() {
                    let deux_lignes = p.used_bytes.is_some() && rect.height() >= 40.0;
                    let y = if deux_lignes { r.center().y - 7.0 } else { r.center().y };
                    painter.text(Pos2::new(r.left() + 6.0, y), Align2::LEFT_CENTER, &nom, FontId::proportional(15.0), Color32::WHITE);
                    if deux_lignes {
                        painter.text(Pos2::new(r.left() + 6.0, y + 15.0), Align2::LEFT_CENTER,
                                     format!("{} utilisés", human(p.used_bytes.unwrap())), FontId::proportional(13.0),
                                     Color32::from_white_alpha(220));
                    }
                } else if detail {
                    petites.push(nom);
                }
                ui.interact(r, ui.scope_id().with((id, p.index)), Sense::hover()).on_hover_text(infobulle(p, ss));
                pos.push((p.index, r.left(), r.right()));
            }
        }
        x += wi;
    }
    if detail && !petites.is_empty() {
        // Hors du cadre de la barre : peintre non rogné.
        ui.painter().text(Pos2::new(rect.left(), rect.bottom() + 4.0), Align2::LEFT_TOP, petites.join(" · "),
                     FontId::proportional(14.0), ui.visuals().weak_text_color());
    }
    pos
}

/// Mini-barre d'un disque (cartes de la liste).
pub fn mini(ui: &mut Ui, l: &LayoutView, largeur: f32, id: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(largeur, 22.0), Sense::hover());
    barre(ui, rect, &l.partitions, l.total_sectors, l.sector_size as u64, id, false);
}

/// Le plan : barre source, barre cible en dessous, même échelle (sauf écart > 4),
/// et des bandes qui relient chaque partition à sa place sur la cible.
pub fn plan(ui: &mut Ui, p: &PlanView) {
    let ss = p.source.sector_size as u64;
    let (src_tot, tgt_tot) = (p.source.total_sectors, p.target_sectors);
    let largeur = ui.available_width();
    let rapport = src_tot.max(tgt_tot) as f32 / src_tot.min(tgt_tot).max(1) as f32;
    let commune = rapport <= 4.0;
    let (ws, wt) = if commune {
        let m = src_tot.max(tgt_tot) as f32;
        (largeur * src_tot as f32 / m, largeur * tgt_tot as f32 / m)
    } else {
        (largeur, largeur)
    };
    let h = 56.0;
    let ecart = 110.0;
    let (zone, _) = ui.allocate_exact_size(Vec2::new(largeur, 24.0 + h + ecart + h + 26.0), Sense::hover());
    let painter = ui.painter_at(zone);
    let txt = ui.visuals().text_color();
    painter.text(zone.left_top(), Align2::LEFT_TOP, format!("Source — {}  ({})", p.source_path, human(src_tot * ss)),
                 FontId::proportional(16.0), txt);
    let rs = Rect::from_min_size(zone.left_top() + Vec2::new(0.0, 24.0), Vec2::new(ws, h));
    let rt = Rect::from_min_size(Pos2::new(zone.left(), rs.bottom() + ecart), Vec2::new(wt, h));
    painter.text(Pos2::new(zone.left(), rt.top() - 20.0), Align2::LEFT_TOP,
                 format!("Cible — {}  ({}){}", p.target_path, human(tgt_tot * ss),
                         if commune { "" } else { "   · échelles différentes" }),
                 FontId::proportional(16.0), txt);
    let ps = barre(ui, rs, &p.source.partitions, src_tot, ss, "src", true);
    if p.target.is_empty() {
        painter.rect_filled(rt, 2.0, libre(ui));
        painter.rect_stroke(rt, 2.0, Stroke::new(1.5, Color32::from_rgb(226, 75, 74)), egui::StrokeKind::Inside);
        painter.text(rt.center(), Align2::CENTER_CENTER, "clonage refusé — voir ci-dessous", FontId::proportional(15.0),
                     Color32::from_rgb(226, 75, 74));
        return;
    }
    let pt = barre(ui, rt, &p.target, tgt_tot, ss, "tgt", true);
    // Bandes de liaison (sous les barres, en transparence).
    for (i, x0s, x1s) in &ps {
        if let Some((_, x0t, x1t)) = pt.iter().find(|(j, ..)| j == i) {
            let role = p.source.partitions.iter().find(|q| q.index == *i).map(|q| q.role.as_str()).unwrap_or("");
            let c = couleur(role);
            let fill = Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 60);
            let bord = Stroke::new(1.0, Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 140));
            let (y0, y1) = (rs.bottom() + 22.0, rt.top() - 26.0); // entre les légendes et le titre de la cible
            ui.painter().add(Shape::convex_polygon(
                vec![Pos2::new(*x0s, y0), Pos2::new(*x1s, y0), Pos2::new(*x1t, y1), Pos2::new(*x0t, y1)],
                fill,
                bord,
            ));
        }
    }
}

/// Carte des secteurs d'une partition en cours de copie (cellules de `Event::Strip`),
/// cellules identiques regroupées (pas de liserés entre elles).
pub fn carte(ui: &mut Ui, cells: &str, hauteur: f32) {
    let v: Vec<char> = cells.chars().collect();
    let n = v.len().max(1);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), hauteur), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 2.0, libre(ui));
    let w = rect.width() / n as f32;
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j < v.len() && v[j] == v[i] {
            j += 1;
        }
        let col = match v[i] {
            '+' => Some(Color32::from_rgb(99, 153, 34)),
            '?' => Some(Color32::from_gray(150)),
            '*' => Some(Color32::from_rgb(239, 159, 39)),
            '-' => Some(Color32::from_rgb(226, 75, 74)),
            _ => None,
        };
        if let Some(col) = col {
            let r = Rect::from_min_max(
                Pos2::new(rect.left() + i as f32 * w, rect.top()),
                Pos2::new(rect.left() + j as f32 * w, rect.bottom()),
            );
            painter.rect_filled(r, 0.0, col);
        }
        i = j;
    }
}
