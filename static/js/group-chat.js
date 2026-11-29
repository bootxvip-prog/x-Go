(() => {
  const groupMeta = document.querySelector('meta[name="group-id"]');
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const userMeta = document.querySelector('meta[name="current-user-id"]');
  const form = document.getElementById("group-message-form");
  const input = document.getElementById("group-message-input");
  const area = document.getElementById("group-message-area");
  const replyBar = document.getElementById("reply-bar");
  const replyInput = document.getElementById("group-reply-id");
  if (!groupMeta || !csrfMeta || !userMeta || !form || !input || !area) return;
  if (!window.xGoSocket) {
    input.disabled = true;
    form.querySelector("button[type='submit']").disabled = true;
    return;
  }

  const groupId = Number(groupMeta.content);
  const userId = Number(userMeta.content);
  const csrfToken = csrfMeta.content;
  const socket = window.xGoSocket;
  let typingTimer;

  function appendMessage(message) {
    if (Number(message.group_id) !== groupId || area.querySelector(`[data-message-id="${message.id}"]`)) return;
    const article = document.createElement("article");
    article.className = `message ${Number(message.sender_id) === userId ? "message-mine" : "message-theirs"}`;
    article.dataset.messageId = String(message.id);
    const sender = document.createElement("strong");
    sender.className = "group-sender";
    sender.textContent = `${message.sender_name} (@${message.sender_username})`;
    const body = document.createElement("div");
    body.className = "message-body";
    body.textContent = message.body;
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const time = document.createElement("time");
    time.textContent = new Date(`${message.created_at.replace(" ", "T")}Z`).toLocaleTimeString("ar", { hour: "2-digit", minute: "2-digit" });
    meta.append(time);
    article.append(sender, body, meta);
    area.append(article);
    area.scrollTop = area.scrollHeight;
  }

  socket.on("group:message:new", appendMessage);
  socket.on("group:message:deleted", ({ group_id: id, message_id: messageId }) => {
    if (Number(id) === groupId) area.querySelector(`[data-message-id="${messageId}"]`)?.remove();
  });
  socket.on("group:message:pinned", ({ group_id: id, message_id: messageId }) => {
    if (Number(id) !== groupId) return;
    const message = area.querySelector(`[data-message-id="${messageId}"]`);
    if (message) message.classList.add("is-pinned");
  });
  socket.on("group:typing", ({ group_id: id, display_name: name }) => {
    if (Number(id) !== groupId) return;
    const indicator = document.getElementById("group-typing");
    indicator.textContent = `${name} يكتب الآن…`;
    window.clearTimeout(typingTimer);
    typingTimer = window.setTimeout(() => { indicator.textContent = ""; }, 1600);
  });

  area.querySelectorAll(".reply-action").forEach((button) => {
    button.addEventListener("click", () => {
      replyInput.value = button.dataset.replyId;
      replyBar.textContent = `رد على ${button.dataset.replyName}: ${button.dataset.replyBody}`;
      replyBar.hidden = false;
      input.focus();
    });
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const body = input.value.trim();
    if (!body || !socket.connected) return;
    socket.emit("group:message:send", {
      group_id: groupId,
      body,
      reply_to_id: replyInput.value || null,
      csrf_token: csrfToken,
    }, (result) => {
      if (!result?.ok) {
        window.alert(result?.error || "تعذر إرسال الرسالة.");
        return;
      }
      input.value = "";
      replyInput.value = "";
      replyBar.hidden = true;
      replyBar.textContent = "";
    });
  });
  input.addEventListener("input", () => {
    if (socket.connected) socket.emit("group:typing", { group_id: groupId, csrf_token: csrfToken });
  });
  document.getElementById("copy-invite")?.addEventListener("click", async () => {
    const link = document.getElementById("invite-link");
    const fullLink = new URL(link.value, window.location.origin).href;
    try {
      await navigator.clipboard.writeText(fullLink);
      document.getElementById("copy-invite").textContent = "تم النسخ";
    } catch {
      link.select();
      document.execCommand("copy");
      document.getElementById("copy-invite").textContent = "تم النسخ";
    }
  });
  area.scrollTop = area.scrollHeight;
})();
