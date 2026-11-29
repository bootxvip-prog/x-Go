(() => {
  const form = document.querySelector("[data-register-form]");
  if (!form) return;

  const username = form.elements.namedItem("username");
  const displayName = form.elements.namedItem("display_name");
  const password = form.elements.namedItem("password");
  const submitButton = form.querySelector("[data-submit-button]");

  const setError = (field, message) => {
    const errorIds = field.getAttribute("aria-describedby").split(" ");
    const error = document.getElementById(errorIds[errorIds.length - 1]);
    error.textContent = message;
    error.hidden = !message;
    field.setAttribute("aria-invalid", message ? "true" : "false");
    return !message;
  };

  const validateUsername = () => {
    const value = username.value.trim();
    if (!value) return setError(username, "أدخل اسم المستخدم.");
    if (!/^[A-Za-z0-9_]{3,24}$/.test(value)) {
      return setError(username, "استخدم 3 إلى 24 حرفاً إنجليزياً أو رقماً أو _.");
    }
    return setError(username, "");
  };

  const validateDisplayName = () => {
    const value = displayName.value.trim();
    if (!value) return setError(displayName, "أدخل اسم العرض.");
    if (value.length > 50) return setError(displayName, "اسم العرض يجب ألا يتجاوز 50 حرفاً.");
    return setError(displayName, "");
  };

  const validatePassword = () => {
    const value = password.value;
    if (!value) return setError(password, "أدخل كلمة المرور.");
    const characters = Array.from(value);
    const valid = characters.length >= 12
      && characters.some((character) => /\p{Ll}/u.test(character))
      && characters.some((character) => /\p{Lu}/u.test(character))
      && characters.some((character) => /\p{Nd}/u.test(character))
      && characters.some((character) => !/[\p{L}\p{N}]/u.test(character));
    return setError(
      password,
      valid ? "" : "password must be 12+ chars with uppercase, lowercase, number, symbol",
    );
  };

  username.addEventListener("input", validateUsername);
  displayName.addEventListener("input", validateDisplayName);
  password.addEventListener("input", validatePassword);

  form.addEventListener("submit", (event) => {
    const valid = [validateUsername(), validateDisplayName(), validatePassword()];
    if (valid.includes(false)) {
      event.preventDefault();
      form.querySelector('[aria-invalid="true"]')?.focus();
      return;
    }
    const label = submitButton.querySelector("[data-submit-label]");
    const spinner = submitButton.querySelector(".auth-spinner");
    label.textContent = "جاري إنشاء الحساب...";
    spinner.hidden = false;
    submitButton.disabled = true;
  });
})();
