(() => {
  const conversationMeta = document.querySelector('meta[name="conversation-id"]');
  const currentUserMeta = document.querySelector('meta[name="current-user-id"]');
  const messageArea = document.getElementById("message-area");
  const form = document.getElementById("message-form");
  const input = document.getElementById("message-input");
  const fileInput = document.getElementById("file-input");
  const attachButton = document.getElementById("attach-button");
  const uploadPreview = document.getElementById("upload-preview");
  const typingIndicator = document.getElementById("typing-indicator");
  const voiceButton = document.getElementById("voice-button");
  const voiceStatus = document.getElementById("voice-status");
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  if (!conversationMeta || !currentUserMeta || !csrfMeta || !messageArea || !form || !input) return;

  const conversationId = Number(conversationMeta.content);
  const currentUserId = Number(currentUserMeta.content);
  const csrfToken = csrfMeta.content;
  const socket = window.xGoSocket;
  let typingTimer;
  let selectedFile = null;
  let previewUrl = null;
  let recorder = null;
  let recordingStream = null;
  let recordingChunks = [];
  let recordingTimer = null;
  let recordingLimit = null;
  let recordingStartedAt = 0;
  let uploadingVoice = false;
  const sentMessageIds = new Set();

  function scrollToLatest() {
    messageArea.scrollTop = messageArea.scrollHeight;
  }

  function addMessage(message) {
    const existing = Array.from(messageArea.querySelectorAll(".message")).find((item) =>
      (message.client_message_id
        && item.dataset.clientMessageId === message.client_message_id)
      || item.dataset.messageId === String(message.id));
    if (existing && existing.dataset.messageId === String(message.id)) return;
    const article = existing || document.createElement("article");
    article.className = `message ${Number(message.sender_id) === currentUserId ? "message-mine" : "message-theirs"}`;
    article.dataset.messageId = String(message.id);
    if (message.client_message_id) {
      article.dataset.clientMessageId = message.client_message_id;
    } else {
      delete article.dataset.clientMessageId;
    }
    article.replaceChildren();
    const body = document.createElement("div");
    body.className = "message-body";
    body.textContent = message.body;
    if (!message.body) body.hidden = true;
    if (message.media) {
      const attachment = document.createElement("a");
      attachment.className = "message-attachment";
      attachment.href = message.media.url;
      attachment.textContent = message.media.name;
      const mimeType = message.media.mime_type;
      if (mimeType.startsWith("image/")) {
        const image = document.createElement("img");
        image.src = message.media.url;
        image.alt = message.media.name;
        attachment.replaceChildren(image);
      } else if (mimeType.startsWith("video/")) {
        const video = document.createElement("video");
        video.src = message.media.url;
        video.controls = true;
        video.preload = "metadata";
        attachment.replaceChildren(video);
      } else if (mimeType.startsWith("audio/")) {
        const audio = document.createElement("audio");
        audio.src = message.media.url;
        audio.controls = true;
        audio.preload = "metadata";
        attachment.replaceChildren(audio);
      } else {
        attachment.download = message.media.name;
      }
      article.append(attachment);
    }
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const time = document.createElement("time");
    time.textContent = new Date(`${message.created_at.replace(" ", "T")}Z`).toLocaleTimeString("ar", { hour: "2-digit", minute: "2-digit" });
    meta.append(time);
    if (article.classList.contains("message-mine")) {
      const status = document.createElement("span");
      status.className = "message-status";
      status.textContent = "✓";
      meta.append(status);
      sentMessageIds.add(String(message.id));
    }
    article.append(body, meta);
    if (!article.isConnected) messageArea.append(article);
    scrollToLatest();
    if (article.classList.contains("message-theirs") && socket?.connected) {
      socket.emit("message:delivered", { message_id: message.id, csrf_token: csrfToken });
    }
  }

  if (socket) {
    socket.on("connect", scrollToLatest);
    socket.on("message:new", (message) => {
      if (Number(message.conversation_id) === conversationId) addMessage(message);
    });
    socket.on("message:status", ({ message_id, status }) => {
      if (status !== "delivered" || !sentMessageIds.has(String(message_id))) return;
      const item = document.querySelector(`[data-message-id="${message_id}"] .message-status`);
      if (item) item.textContent = "✓✓";
    });
    socket.on("messages:read", ({ conversation_id: id }) => {
      if (Number(id) !== conversationId) return;
      messageArea.querySelectorAll(".message-mine .message-status").forEach((item) => {
        item.textContent = "✓✓";
        item.classList.add("is-read");
      });
    });
    socket.on("typing", ({ conversation_id: id, display_name: name }) => {
      if (Number(id) !== conversationId) return;
      typingIndicator.textContent = `${name} يكتب الآن…`;
      window.clearTimeout(typingTimer);
      typingTimer = window.setTimeout(() => { typingIndicator.textContent = ""; }, 1800);
    });
  }

  function displaySelectedFile(file) {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    uploadPreview.replaceChildren();
    uploadPreview.hidden = !file;
    selectedFile = file;
    if (!file) return;
    const label = document.createElement("span");
    label.textContent = `${file.name} · ${(file.size / (1024 * 1024)).toFixed(1)} MB`;
    uploadPreview.append(label);
    if (file.type.startsWith("image/")) {
      previewUrl = URL.createObjectURL(file);
      const image = document.createElement("img");
      image.src = previewUrl;
      image.alt = "معاينة المرفق";
      uploadPreview.prepend(image);
    } else if (file.type.startsWith("video/")) {
      previewUrl = URL.createObjectURL(file);
      const video = document.createElement("video");
      video.src = previewUrl;
      video.controls = true;
      uploadPreview.prepend(video);
    }
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "button button-outline";
    remove.textContent = "إلغاء المرفق";
    remove.addEventListener("click", () => displaySelectedFile(null), { once: true });
    uploadPreview.append(remove);
  }

  function uploadFile(file) {
    return new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      const data = new FormData();
      data.append("csrf_token", csrfToken);
      data.append("conversation_id", String(conversationId));
      data.append("file", file);
      request.open("POST", "/media/upload");
      request.upload.addEventListener("progress", (event) => {
        if (event.lengthComputable) {
          const progress = Math.round((event.loaded / event.total) * 100);
          if (uploadingVoice && voiceStatus) voiceStatus.textContent = `جارٍ إرسال الرسالة الصوتية: ${progress}%`;
          else uploadPreview.dataset.progress = String(progress);
        }
      });
      request.addEventListener("load", () => {
        let response;
        try {
          response = JSON.parse(request.responseText);
        } catch {
          reject(new Error("تعذر قراءة استجابة رفع الملف."));
          return;
        }
        if (request.status >= 200 && request.status < 300 && response.ok) resolve(response);
        else reject(new Error(response.error || "فشل رفع الملف."));
      });
      request.addEventListener("error", () => reject(new Error("انقطع الاتصال أثناء رفع الملف.")));
      request.send(data);
    });
  }

  function sendMessage(body, mediaId, clientMessageId) {
    const data = {
      conversation_id: conversationId,
      body,
      media_id: mediaId,
      client_message_id: clientMessageId,
      csrf_token: csrfToken,
    };
    if (!socket?.connected) {
      return fetch("/api/send_message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(data),
      }).then(async (response) => {
        const result = await response.json();
        if (response.ok && result?.ok) return result.message;
        throw new Error(result?.error || "تعذر إرسال الرسالة.");
      });
    }
    return new Promise((resolve, reject) => {
      socket.emit("message:send", data, (result) => {
        if (result?.ok) resolve(result.message);
        else reject(new Error(result?.error || "تعذر إرسال الرسالة."));
      });
    });
  }

  attachButton.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => displaySelectedFile(fileInput.files?.[0] || null));

  function stopRecordingTracks() {
    if (recordingStream) recordingStream.getTracks().forEach((track) => track.stop());
    recordingStream = null;
  }

  async function startVoiceRecording() {
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder !== "function") {
      voiceStatus.textContent = "التسجيل الصوتي غير مدعوم في هذا المتصفح. استخدم متصفحاً حديثاً واتصال HTTPS.";
      return;
    }
    try {
      recordingStream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const formats = ["audio/webm;codecs=opus", "audio/mp4", "audio/ogg;codecs=opus"];
      const mimeType = formats.find((type) => MediaRecorder.isTypeSupported(type));
      const activeRecorder = new MediaRecorder(recordingStream, mimeType ? { mimeType } : undefined);
      recorder = activeRecorder;
      recordingChunks = [];
      let recordingFailed = false;
      activeRecorder.addEventListener("dataavailable", (event) => {
        if (event.data.size) recordingChunks.push(event.data);
      });
      activeRecorder.addEventListener("error", () => {
        recordingFailed = true;
        window.clearInterval(recordingTimer);
        window.clearTimeout(recordingLimit);
        stopRecordingTracks();
        recorder = null;
        voiceButton?.classList.remove("is-recording");
        voiceButton?.setAttribute("aria-label", "تسجيل رسالة صوتية");
        voiceStatus.textContent = "تعذر تسجيل الصوت. تحقق من إذن الميكروفون وحاول مجدداً.";
      }, { once: true });
      activeRecorder.addEventListener("stop", async () => {
        window.clearInterval(recordingTimer);
        window.clearTimeout(recordingLimit);
        stopRecordingTracks();
        voiceButton?.classList.remove("is-recording");
        voiceButton?.setAttribute("aria-label", "تسجيل رسالة صوتية");
        if (recordingFailed) return;
        const recording = new Blob(recordingChunks, { type: activeRecorder.mimeType || "audio/webm" });
        if (recorder === activeRecorder) recorder = null;
        if (!recording.size) {
          voiceStatus.textContent = "لم يتم تسجيل صوت.";
          return;
        }
        const extension = recording.type.includes("mp4") ? "m4a"
          : recording.type.includes("ogg") ? "ogg" : "weba";
        const file = new File([recording], `voice-${Date.now()}.${extension}`, { type: recording.type });
        uploadingVoice = true;
        voiceStatus.textContent = "جارٍ رفع الرسالة الصوتية...";
        try {
          const media = await uploadFile(file);
          const message = await sendMessage("", media.media_id);
          if (message) addMessage(message);
          voiceStatus.textContent = "تم إرسال الرسالة الصوتية.";
        } catch (error) {
          voiceStatus.textContent = error.message;
        } finally {
          uploadingVoice = false;
        }
      }, { once: true });
      recorder.start();
      recordingStartedAt = Date.now();
      voiceButton.classList.add("is-recording");
      voiceButton.setAttribute("aria-label", "إيقاف التسجيل وإرساله");
      voiceStatus.textContent = "جارٍ التسجيل… اضغط الزر لإيقاف التسجيل وإرسال الصوت.";
      recordingTimer = window.setInterval(() => {
        const seconds = Math.floor((Date.now() - recordingStartedAt) / 1000);
        voiceStatus.textContent = `جارٍ التسجيل… ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
      }, 500);
      recordingLimit = window.setTimeout(() => {
        if (recorder?.state === "recording") recorder.stop();
      }, 120_000);
    } catch (error) {
      stopRecordingTracks();
      voiceStatus.textContent = error.name === "NotAllowedError" || error.name === "SecurityError"
        ? "لم يُسمح بالميكروفون. فعّل إذن الميكروفون من إعدادات الموقع في المتصفح، ثم حاول مجدداً."
        : "تعذر تشغيل الميكروفون. تحقق من توصيله وعدم استخدامه في تطبيق آخر.";
    }
  }

  voiceButton?.addEventListener("click", () => {
    if (recorder?.state === "recording") recorder.stop();
    else if (!recorder) startVoiceRecording();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = input.value.trim();
    if (!body && !selectedFile) return;
    const submit = form.querySelector("button[type='submit']");
    const clientMessageId = globalThis.crypto?.randomUUID
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    submit.disabled = true;
    try {
      const media = selectedFile ? await uploadFile(selectedFile) : null;
      addMessage({
        id: `pending-${clientMessageId}`,
        client_message_id: clientMessageId,
        conversation_id: conversationId,
        sender_id: currentUserId,
        sender_name: "",
        body,
        created_at: new Date().toISOString().slice(0, 19),
        media: media ? {
          id: media.media_id,
          name: media.name,
          mime_type: media.mime_type,
          url: media.url,
        } : null,
      });
      const message = await sendMessage(body, media?.media_id, clientMessageId);
      if (message) addMessage(message);
      input.value = "";
      fileInput.value = "";
      displaySelectedFile(null);
    } catch (error) {
      messageArea.querySelectorAll(".message[data-client-message-id]").forEach((item) => {
        if (item.dataset.clientMessageId === clientMessageId) item.remove();
      });
      window.alert(error.message);
    } finally {
      submit.disabled = false;
      delete uploadPreview.dataset.progress;
    }
  });

  input.addEventListener("input", () => {
    if (socket?.connected) socket.emit("typing", { conversation_id: conversationId, csrf_token: csrfToken });
  });

  scrollToLatest();
})();
