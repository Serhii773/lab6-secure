// Клієнтські підказки. Уся перевірка безпеки дублюється на сервері.
document.addEventListener("DOMContentLoaded", () => {
  // --- Оновлення CAPTCHA
  const refresh = document.getElementById("captcha-refresh");
  if (refresh) {
    refresh.addEventListener("click", () => {
      const img = document.getElementById("captcha-img");
      img.src = img.src.split("?")[0] + "?r=" + Date.now();
      document.getElementById("captcha").value = "";
    });
  }

  // --- Підтвердження небезпечних дій
  document.querySelectorAll("[data-confirm]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      if (!confirm(btn.dataset.confirm)) e.preventDefault();
    });
  });

  // --- Індикатор сили пароля + чекліст політики
  const pw = document.querySelector("input[data-strength]");
  if (!pw) return;
  const bar = document.getElementById("meter-bar");
  const text = document.getElementById("meter-text");
  const serverBox = document.getElementById("server-check");
  const csrf = document.querySelector("input[name=_csrf]").value;
  const rules = {
    len: (p) => p.length >= 8,
    upper: (p) => /\p{Lu}/u.test(p),
    lower: (p) => /\p{Ll}/u.test(p),
    digit: (p) => /\p{Nd}/u.test(p),
    symbol: (p) => /[^\p{L}\p{N}\s]/u.test(p),
  };
  const levels = [
    ["Дуже слабкий", "#b3261e"], ["Слабкий", "#d9534f"], ["Середній", "#e0a100"],
    ["Добрий", "#5aa05a"], ["Сильний", "#1d7a4a"],
  ];

  function score(p) {
    if (!p) return -1;
    let s = 0;
    const classes = ["upper", "lower", "digit", "symbol"].filter((r) => rules[r](p)).length;
    s += Math.min(classes, 4) * 0.6;
    s += Math.min(p.length, 20) / 20 * 2;
    if (/(.)\1{2,}/.test(p)) s -= 0.7;                       // повтори aaa
    if (/(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)/i.test(p)) s -= 0.7;
    if (!Object.values(rules).every((f) => f(p))) s = Math.min(s, 1.5);
    return Math.max(0, Math.min(4, Math.floor(s)));
  }

  let timer;
  pw.addEventListener("input", () => {
    const p = pw.value;
    for (const [name, fn] of Object.entries(rules)) {
      const li = document.querySelector(`#policy li[data-rule=${name}]`);
      li.classList.toggle("ok", fn(p));
    }
    const s = score(p);
    if (s < 0) { bar.style.width = "0"; text.textContent = ""; }
    else {
      bar.style.width = (s + 1) * 20 + "%";
      bar.style.background = levels[s][1];
      text.textContent = "Надійність: " + levels[s][0];
    }
    // Серверна перевірка (поширені паролі, email в паролі тощо)
    clearTimeout(timer);
    timer = setTimeout(async () => {
      if (!p) { serverBox.textContent = ""; return; }
      const body = new URLSearchParams({
        _csrf: csrf, password: p,
        email: (document.getElementById("email") || {}).value || "",
        name: (document.getElementById("name") || {}).value || "",
      });
      try {
        const r = await fetch("/password-check", { method: "POST", body });
        const data = await r.json();
        const extra = data.errors.filter((e) => /поширених|email|ім'я/.test(e));
        serverBox.textContent = extra.join(" ");
      } catch (_) { /* підказка необов'язкова */ }
    }, 350);
  });
});
