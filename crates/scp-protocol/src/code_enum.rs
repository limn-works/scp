//! The one-row-per-value table that defines a fieldless wire enumeration.

/// Defines a fieldless wire enumeration from one row per value, each row a
/// variant and its code, as `verdict_cause_enum!` defines a verdict cause
/// from one variant list.
///
/// The enum is `#[repr($repr)]` with each row's code as its discriminant, so
/// two rows that share a code do not compile (E0081), and the row syntax
/// requires a code for every variant. `ALL`, `code` and `from_code` read the
/// same rows, so a value outside them cannot exist. `code` has the enum's
/// visibility; `ALL` and `from_code` are `pub(crate)`.
///
/// Two rows with one code are rejected:
///
/// ```compile_fail,E0081
/// scp_protocol::code_enum! {
///     /// Two rows share code 1.
///     pub enum Duplicate: u8 {
///         A = 1,
///         B = 1,
///     }
/// }
/// ```
///
/// Distinct codes compile, and each code reads back as its row:
///
/// ```
/// scp_protocol::code_enum! {
///     /// Two rows, two codes.
///     pub enum Distinct: u8 {
///         A = 1,
///         B = 2,
///     }
/// }
/// assert_eq!(Distinct::from_code(2), Some(Distinct::B));
/// assert_eq!(Distinct::from_code(3), None);
/// assert_eq!(Distinct::A.code(), 1);
/// ```
#[doc(hidden)]
#[macro_export]
macro_rules! code_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident: $repr:ty {
            $( $(#[$variant_meta:meta])* $variant:ident = $code:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr($repr)]
        $vis enum $name {
            $( $(#[$variant_meta])* $variant = $code, )+
        }

        impl $name {
            /// Every value, in row order.
            pub(crate) const ALL: [Self; [$($code),+].len()] = [$(Self::$variant),+];

            /// The value's code.
            #[must_use]
            $vis const fn code(self) -> $repr {
                self as $repr
            }

            /// The value whose row gives `code`, or `None` when no row does.
            /// Crate-visible: a public enum's one public decoder is the
            /// `TryFrom` its module writes, with a typed error.
            #[must_use]
            pub(crate) const fn from_code(code: $repr) -> Option<Self> {
                let mut index = 0;
                while index < Self::ALL.len() {
                    if Self::ALL[index].code() == code {
                        return Some(Self::ALL[index]);
                    }
                    index += 1;
                }
                None
            }
        }
    };
}
