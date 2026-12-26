# RST Bastion web console

React, TypeScript, Vite and Tailwind CSS. `npm run build` writes to
`../server/resource/build`, which the Go server embeds.

```bash
npm ci
npm run dev      # proxies /api to http://127.0.0.1:8088; set BACKEND_URL to change it
npm run lint
npm run build
```

Text is written in Chinese with `t("…")` and translated in `src/locales/en`; see
[docs/I18N.md](../docs/I18N.md).
