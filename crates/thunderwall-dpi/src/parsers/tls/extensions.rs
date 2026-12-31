use super::ja4::Ja4Collector;
use super::view::HandshakeView;
use super::{
    EXT_ALPN, EXT_ECH, EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_VERSIONS,
    TlsScratch, is_grease,
};

#[derive(Default)]
pub(super) struct ParsedExtensions {
    pub(super) has_sni: bool,
    pub(super) has_ech: bool,
    pub(super) max_supported_ver: Option<u16>,
}

pub(super) fn parse_extensions(
    view: &HandshakeView<'_, '_>,
    mut pos: usize,
    exts_end: usize,
    ja4: &mut Ja4Collector,
    out: &mut ParsedExtensions,
    scratch: &mut TlsScratch,
) -> bool {
    while pos < exts_end {
        let (Some(ext_type), Some(ext_len_u16)) = (view.u16_at(pos), view.u16_at(pos + 2)) else {
            return false;
        };
        let ext_data = pos + 4;
        let ext_len = usize::from(ext_len_u16);
        let Some(cur_ext_end) = ext_data.checked_add(ext_len) else {
            return false;
        };
        if cur_ext_end > exts_end {
            return false;
        }
        ja4.push_ext(ext_type);

        match ext_type {
            EXT_SERVER_NAME => {
                if !parse_sni_ext(view, ext_data, ext_len, &mut out.has_sni, scratch) {
                    return false;
                }
            }
            EXT_ALPN => {
                if !parse_alpn_ext(view, ext_data, ext_len, ja4, scratch) {
                    return false;
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                if !parse_supported_versions_ext(
                    view,
                    ext_data,
                    ext_len,
                    &mut out.max_supported_ver,
                ) {
                    return false;
                }
            }
            EXT_SIGNATURE_ALGORITHMS => {
                if !parse_sigalgs_ext(view, ext_data, ext_len, ja4) {
                    return false;
                }
            }
            EXT_ECH => out.has_ech = true,
            _ => {}
        }

        pos = cur_ext_end;
    }
    true
}

fn parse_sni_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    has_sni: &mut bool,
    scratch: &mut TlsScratch,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if 2 + list_len > ext_len {
        return false;
    }
    let mut cursor = ext_data + 2;
    let list_end = cursor + list_len;
    while cursor < list_end {
        let (Some(name_type), Some(name_len_u16)) = (view.byte_at(cursor), view.u16_at(cursor + 1))
        else {
            return false;
        };
        let name_start = cursor + 3;
        let name_len = usize::from(name_len_u16);
        let Some(name_end) = name_start.checked_add(name_len) else {
            return false;
        };
        if name_end > list_end {
            return false;
        }
        if name_type == 0 && name_len > 0 && !*has_sni {
            *has_sni = true;
            scratch.sni_len = 0;
            if name_len <= scratch.sni.len()
                && view.copy_range(name_start, &mut scratch.sni[..name_len])
                && core::str::from_utf8(&scratch.sni[..name_len]).is_ok()
            {
                scratch.sni_len = name_len;
            }
        }
        cursor = name_end;
    }
    true
}

fn parse_alpn_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    ja4: &mut Ja4Collector,
    scratch: &mut TlsScratch,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if 2 + list_len > ext_len {
        return false;
    }
    if list_len == 0 {
        return true;
    }
    let Some(proto_len_u8) = view.byte_at(ext_data + 2) else {
        return false;
    };
    let proto_len = usize::from(proto_len_u8);
    let proto_start = ext_data + 3;
    if proto_len == 0 || 1 + proto_len > list_len {
        return false;
    }
    scratch.alpn_len = 0;
    if view.copy_range(proto_start, &mut scratch.alpn[..proto_len]) {
        ja4.has_alpn = true;
        ja4.alpn_first = scratch.alpn[0];
        ja4.alpn_last = scratch.alpn[proto_len - 1];
        if core::str::from_utf8(&scratch.alpn[..proto_len]).is_ok() {
            scratch.alpn_len = proto_len;
        }
    }
    true
}

fn parse_supported_versions_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    max_ver: &mut Option<u16>,
) -> bool {
    if ext_len < 1 {
        return false;
    }
    let Some(list_len_u8) = view.byte_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u8);
    if list_len % 2 != 0 || 1 + list_len != ext_len {
        return false;
    }
    let mut cursor = ext_data + 1;
    let end = cursor + list_len;
    while cursor < end {
        let Some(ver) = view.u16_at(cursor) else {
            return false;
        };
        if !is_grease(ver) {
            *max_ver = Some(max_ver.map_or(ver, |cur| cur.max(ver)));
        }
        cursor += 2;
    }
    true
}

fn parse_sigalgs_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    ja4: &mut Ja4Collector,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if list_len % 2 != 0 || 2 + list_len != ext_len {
        return false;
    }
    let mut cursor = ext_data + 2;
    let end = cursor + list_len;
    while cursor < end {
        let Some(sigalg) = view.u16_at(cursor) else {
            return false;
        };
        ja4.push_sigalg(sigalg);
        cursor += 2;
    }
    true
}
