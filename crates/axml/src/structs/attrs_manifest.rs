//! The names of the enum and flag values of the framework's attributes.

use std::borrow::Cow;
use std::fmt::Write;

mod table;

/// How the values of an attribute combine.
#[derive(Clone, Copy)]
enum Kind {
    /// One value at a time.
    Enum,
    /// Values ORed together.
    Flag,
}

/// The values of an attribute: names with their values.
type Values = &'static [(&'static str, u32)];

/// Decode a framework enum or flag set, preserving any unknown bits.
///
/// See: <https://cs.android.com/android/platform/superproject/main/+/main:frameworks/base/core/res/res/values/attrs_manifest.xml>
pub fn get_attr_value<'a>(name: &'a str, value: &'a u32) -> Option<Cow<'a, str>> {
    let (kind, items) = table::attr(name)?;
    match kind {
        Kind::Enum => {
            for &(label, number) in items {
                if number == *value {
                    return Some(Cow::Borrowed(label));
                }
            }
            Some(Cow::Owned(value.to_string()))
        }
        Kind::Flag => {
            // The generated table is sorted descending, so zero can only be last.
            if *value == 0 {
                return items
                    .last()
                    .filter(|(_, mask)| *mask == 0)
                    .map(|&(label, _)| Cow::Borrowed(label));
            }

            let mut remaining = *value;
            let mut decoded = String::new();
            for &(label, mask) in items {
                if mask == 0 || remaining & mask != mask {
                    continue;
                }
                if mask == *value {
                    return Some(Cow::Borrowed(label));
                }
                if decoded.is_empty() {
                    // Leave room for more names or the unknown-bit suffix.
                    decoded.reserve(label.len() + 32);
                } else {
                    decoded.push('|');
                }
                decoded.push_str(label);
                remaining &= !mask;
                if remaining == 0 {
                    break;
                }
            }

            if decoded.is_empty() {
                return None;
            }
            if remaining != 0 {
                write!(decoded, "|0x{remaining:08x}").expect("writing to a String cannot fail");
            }
            Some(Cow::Owned(decoded))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_flags_use_the_declared_name_when_available() {
        for (attr, expected) in [
            ("autoLink", "none"),
            ("direction", "left_to_right"),
            ("displayOptions", "none"),
            ("dreamCategory", "none"),
            ("fadingEdge", "none"),
            ("imeOptions", "normal"),
            ("importantForAutofill", "auto"),
            ("importantForContentCapture", "auto"),
            ("inputType", "none"),
            ("persistentDrawingCache", "none"),
            ("protectionLevel", "normal"),
            ("requiresFadingEdge", "none"),
            ("resizeMode", "none"),
            ("rotationAnimation", "rotate"),
            ("scrollCaptureHint", "auto"),
            ("scrollIndicators", "none"),
            ("scrollbars", "none"),
            ("searchKeyphraseRecognitionFlags", "none"),
            ("showAsAction", "never"),
            ("showDividers", "none"),
            ("textStyle", "normal"),
            ("uiOptions", "none"),
            ("windowSoftInputMode", "stateUnspecified"),
        ] {
            assert_eq!(
                get_attr_value(attr, &0).as_deref(),
                Some(expected),
                "{attr}"
            );
        }

        assert_eq!(get_attr_value("foregroundServiceType", &0), None);
    }

    #[test]
    fn flags_keep_unknown_bits_alongside_known_names() {
        assert_eq!(
            get_attr_value("foregroundServiceType", &0x8000_0001).as_deref(),
            Some("dataSync|0x80000000")
        );
    }

    #[test]
    fn multiple_flags_keep_unknown_bits() {
        assert_eq!(
            get_attr_value("foregroundServiceType", &0x8000_0003).as_deref(),
            Some("mediaPlayback|dataSync|0x80000000")
        );
    }

    #[test]
    fn entirely_unknown_flags_use_the_typed_value_fallback() {
        assert_eq!(get_attr_value("foregroundServiceType", &0x8000_0000), None);
    }

    #[test]
    fn test_attr_value_1() {
        let value = get_attr_value("installLocation", &1);
        assert_eq!(value, Some(Cow::Owned("internalOnly".to_owned())))
    }

    #[test]
    fn test_attr_value_2() {
        let value = get_attr_value("recreateOnConfigChanges", &3);
        assert_eq!(value, Some(Cow::Owned("mnc|mcc".to_owned())))
    }

    #[test]
    fn test_attr_value_3() {
        let value = get_attr_value("configChanges", &0x130);
        assert_eq!(
            value,
            Some(Cow::Owned(
                "screenLayout|keyboardHidden|keyboard".to_owned()
            ))
        )
    }

    #[test]
    fn test_attr_value_4() {
        let value = get_attr_value("protectionLevel", &3);
        assert_eq!(value, Some(Cow::Owned("signatureOrSystem".to_owned())))
    }

    #[test]
    fn test_attr_value_5() {
        let value = get_attr_value("screenOrientation", &u32::MAX);
        assert_eq!(value, Some(Cow::Owned("unspecified".to_owned())))
    }
}
