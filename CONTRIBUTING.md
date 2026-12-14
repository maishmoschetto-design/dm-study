# Contributing

Thanks for looking at this project. It is a small, dependency-free static site:
vanilla HTML/CSS/JS plus the WebCrypto API, deployed on GitHub Pages.

## Ground rules
- No build step and no runtime dependencies; keep it that way.
- Never commit passwords, keys, or decrypted book content.
- Changes to crypto parameters (PBKDF2 iterations, AES-GCM usage, key storage)
  need a clear explanation in the pull request.
- Test on a phone-sized viewport as well as desktop; the primary reader is a
  child using a tablet/phone.

## Good first contributions
- Accessibility: focus states, larger tap targets, reduced-motion support.
- Reading comfort: font-size persistence, line-height options, night mode.
- Performance: lazy-decryption and image-loading improvements.
