# Changelog

## 1.0.2 (2026-12-17)
- Marketplace listing update: refreshed description, installation and configuration
  instructions. No code changes from 1.0.1; the 1.0.1 security fix is included.

## 1.0.1 (2026-12-16)

### Security
- **Payment callback (IPN) authentication bypass fixed.** The callback verified the
  `Authorization` header against the stored public key and secret key without checking
  that they had been configured. On a store where the API credentials were never saved,
  anyone could sign a callback with an empty key and mark an unpaid order as paid.
  The callback now:
  - rejects every request while either the public key or the secret key is unset;
  - checks the public key and signature before looking at any other field, including
    cancellation callbacks;
  - only updates orders that were placed with this payment method.
- The `Authorization` header is now matched case-insensitively, so genuine callbacks are
  no longer rejected on servers that lower-case header names.

Thanks to **Naoki Kawahigashi** for reporting this issue (reported via WPScan for the
WooCommerce edition of ABC Crypto Checkout; the same flaw was present in this OpenCart module).

## 1.0.0
- Initial release.
