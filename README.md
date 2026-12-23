# Portfolio API

Express-бекенд для проєкту портфоліо (`new-portfolio`): автентифікація (access-сесії та `HttpOnly` refresh-cookie з CSRF-перевіркою), OTP-верифікація email, керування профілем і ролями (`user`, `admin`, `developer`), CRUD для постів та завантаження обкладинок. Призначений для розгортання як окремого Node.js-сервісу (наприклад, на Render) у парі з фронтендом на Cloudflare Pages або GitHub Pages.

## Структура проєкту

* `server.js` — Express API, маршрути автентифікації, профілю, адміністрування, постів та завантаження обкладинок
* `sessionStore.js` — керування access-сесіями, refresh-токенами, rate-limit та OTP-записами
* `session.json` — початковий файл стану сесій (у репозиторії має бути без активних токенів)
* `db.json` — локальне JSON-сховище користувачів і стартових постів
* `uploads/covers/` — директорія для завантажених обкладинок постів
* `package.json` / `package-lock.json` — залежності (`cors`, `express`, `multer`) та скрипт запуску

## Змінні оточення

Задаються у панелі хостингу (локальний `.env` у репозиторій не комітиться):

```env
NODE_ENV=production
PORT=3000
EMAIL_VERIFICATION_MODE=disabled
CORS_ORIGINS=[https://helen-k-portfolio.pages.dev](https://helen-k-portfolio.pages.dev)
COOKIE_SAMESITE=none
COOKIE_SECURE=true
RESEND_API_KEY=
MAIL_FROM=Onboarding <onboarding@resend.dev>
