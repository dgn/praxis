// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Via header injection per [RFC 9110 Section 7.6.3].
//!
//! A proxy SHOULD append a `Via` header to forwarded requests
//! and responses indicating the received protocol version and
//! proxy pseudonym.
//!
//! [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3

use http::{HeaderMap, HeaderValue, Version};

// -----------------------------------------------------------------------------
// Via Entry
// -----------------------------------------------------------------------------

/// Build a Via header value for the given protocol version.
///
/// Returns a static string like `"1.1 praxis"` or `"2.0 praxis"`.
/// The pseudonym is hardcoded per [RFC 9110 Section 7.6.3].
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
fn via_value(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9 praxis",
        Version::HTTP_10 => "1.0 praxis",
        Version::HTTP_11 => "1.1 praxis",
        Version::HTTP_2 => "2 praxis",
        Version::HTTP_3 => "3 praxis",
        _ => {
            tracing::warn!(?version, "unknown HTTP version in Via header, defaulting to 1.1");
            "1.1 praxis"
        },
    }
}

/// Pre-validated [`http::HeaderValue`] for [`via_value`]'s entry.
fn via_header_value(entry: &'static str) -> HeaderValue {
    const V09: HeaderValue = HeaderValue::from_static("0.9 praxis");
    const V10: HeaderValue = HeaderValue::from_static("1.0 praxis");
    const V11: HeaderValue = HeaderValue::from_static("1.1 praxis");
    const V2: HeaderValue = HeaderValue::from_static("2 praxis");
    const V3: HeaderValue = HeaderValue::from_static("3 praxis");
    match entry {
        "0.9 praxis" => V09,
        "1.0 praxis" => V10,
        "2 praxis" => V2,
        "3 praxis" => V3,
        _ => V11,
    }
}

/// Combine existing `Via` field-lines with this proxy's `entry`.
///
/// [RFC 9110 Section 7.6.3] treats multiple `Via` field-lines as a
/// single comma-separated list, so every prior entry is preserved.
/// Returns `None` when there is no valid chain to keep (absent, empty,
/// or any non-UTF-8 line), signalling the caller to write the
/// pre-validated static value outright rather than emit a malformed
/// header.
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
fn combined_via(headers: &HeaderMap, entry: &str) -> Option<String> {
    let mut existing: Vec<&str> = Vec::new();
    for value in headers.get_all("via") {
        // A non-UTF-8 line means the chain cannot be rebuilt safely.
        let text = value.to_str().ok()?;
        if !text.is_empty() {
            existing.push(text);
        }
    }
    (!existing.is_empty()).then(|| format!("{}, {entry}", existing.join(", ")))
}

// -----------------------------------------------------------------------------
// Via Field
// -----------------------------------------------------------------------------

/// The `Via` field to forward for a message received over `version`: every
/// prior entry in `headers` followed by this proxy's own.
///
/// A chain that cannot be rebuilt (absent, empty, or any non-UTF-8 line)
/// is replaced by this proxy's entry alone.
pub(crate) fn extended(headers: &HeaderMap, version: Version) -> HeaderValue {
    let entry = via_value(version);
    combined_via(headers, entry)
        .and_then(|combined| HeaderValue::from_str(&combined).ok())
        .unwrap_or_else(|| via_header_value(entry))
}

/// Append this proxy's Via entry to an `http` header map.
#[cfg(any(feature = "hedged-requests", feature = "hyper"))]
pub(crate) fn append(headers: &mut HeaderMap, version: Version) {
    let value = extended(headers, version);
    headers.insert(http::header::VIA, value);
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Existing `Via` field-lines, the received version, the forwarded field.
    type Case = (&'static [&'static [u8]], Version, &'static str);

    /// A field-line that is not UTF-8.
    const NON_UTF8: &[u8] = &[0x80, 0xFF];

    #[test]
    fn the_chain_is_extended_or_replaced_by_this_proxy() {
        // (existing Via field-lines, received version) -> forwarded field
        let cases: [Case; 9] = [
            (&[], Version::HTTP_11, "1.1 praxis"),
            (&[], Version::HTTP_2, "2 praxis"),
            (&[], Version::HTTP_10, "1.0 praxis"),
            (&[], Version::HTTP_3, "3 praxis"),
            (&[b"1.0 a"], Version::HTTP_11, "1.0 a, 1.1 praxis"),
            (&[b"1.0 a", b"1.1 b"], Version::HTTP_2, "1.0 a, 1.1 b, 2 praxis"),
            (&[b""], Version::HTTP_11, "1.1 praxis"),
            (&[NON_UTF8], Version::HTTP_11, "1.1 praxis"),
            (&[b"1.0 a", NON_UTF8], Version::HTTP_11, "1.1 praxis"),
        ];
        for (existing, version, expected) in cases {
            let mut headers = HeaderMap::new();
            for line in existing {
                let value = HeaderValue::from_bytes(line);
                headers.append(
                    http::header::VIA,
                    value.unwrap_or_else(|_| HeaderValue::from_static("")),
                );
            }
            assert_eq!(extended(&headers, version), expected, "{existing:?} over {version:?}");
        }
    }
}
