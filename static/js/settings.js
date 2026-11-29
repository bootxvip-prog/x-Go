(() => {
  const avatarInput = document.getElementById("settings-avatar-input");
  const avatarPreview = document.getElementById("settings-avatar-preview");
  const avatarPlaceholder = document.getElementById("settings-avatar-placeholder");
  let previewUrl = null;
  avatarInput?.addEventListener("change", () => {
    const file = avatarInput.files?.[0];
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    if (!file || !avatarPreview) return;
    previewUrl = URL.createObjectURL(file);
    avatarPreview.src = previewUrl;
    avatarPreview.hidden = false;
    if (avatarPlaceholder) avatarPlaceholder.hidden = true;
  });

  const desktopToggle = document.querySelector("input[name='desktop_notifications']");
  if (!desktopToggle || !("Notification" in window)) return;

  desktopToggle.addEventListener("change", async () => {
    if (!desktopToggle.checked || Notification.permission !== "default") return;
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      desktopToggle.checked = false;
      window.alert("لم يُسمح بإشعارات سطح المكتب. يمكنك تفعيلها من إعدادات الموقع في المتصفح.");
    }
  });
})();
