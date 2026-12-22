# Portfolio API

Express-бекенд для проєкту портфоліо (`new-portfolio`): авторизація, сесії, CSRF-захист та базові маршрути постів. Призначений для розгортання як окремого Node.js-сервісу (наприклад, на Render) у парі з фронтендом на GitHub Pages або Cloudflare Pages.

## Структура проєкту

* `server.js` — Express API, маршрути авторизації, сесій та постів
* `sessionStore.js` — керування сесіями
* `session.json` — початковий файл стану сесій
* `db.json` — локальне JSON-сховище користувачів і стартових постів
* `package.json` / `package-lock.json` — залежності та скрипт запуску

## Змінні оточення

Задаються у панелі хостингу (локальний `.env` у репозиторій не комітиться):

```env
NODE_ENV=production
EMAIL_VERIFICATION_MODE=disabled
CORS_ORIGINS=https://<your-username>.github.io
COOKIE_SAMESITE=none
COOKIE_SECURE=true
