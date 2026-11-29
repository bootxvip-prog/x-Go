(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  const userId = Number(document.querySelector('meta[name="current-user-id"]')?.content);
  if (!csrfToken || !userId || typeof io !== "function") return;

  const enabled = document.querySelector('meta[name="notifications-enabled"]')?.content === "1";
  const desktop = document.querySelector('meta[name="desktop-notifications"]')?.content === "1";
  const sound = document.querySelector('meta[name="notification-sound"]')?.content === "1";
  const vibration = document.querySelector('meta[name="notification-vibration"]')?.content === "1";
  const preview = document.querySelector('meta[name="notification-preview"]')?.content === "1";
  const socket = io({
    transports: ["polling", "websocket"],
    auth: { csrfToken },
    reconnectionDelay: 250,
    reconnectionDelayMax: 1000,
    timeout: 5000,
  });
  window.xGoSocket = socket;

  function notify(title, body, tag) {
    if (!enabled) return;
    if (sound && document.hidden && window.AudioContext) {
      const audio = new AudioContext();
      const oscillator = audio.createOscillator();
      const gain = audio.createGain();
      oscillator.connect(gain);
      gain.connect(audio.destination);
      oscillator.frequency.value = 660;
      gain.gain.setValueAtTime(0.06, audio.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, audio.currentTime + 0.18);
      oscillator.start();
      oscillator.stop(audio.currentTime + 0.18);
      oscillator.onended = () => audio.close();
    }
    if (vibration && navigator.vibrate) navigator.vibrate(120);
    if (desktop && document.hidden && "Notification" in window
        && Notification.permission === "granted") {
      new Notification(title, { body, tag });
    }
  }

  socket.on("message:new", (message) => {
    if (Number(message.sender_id) === userId) return;
    notify(message.sender_name || "x Go", preview ? message.body : "لديك رسالة جديدة.", `message-${message.id}`);
  });
  socket.on("notification:new", (notification) => {
    if (notification.kind === "message") return;
    notify("x Go", notification.message, notification.kind);
  });
  socket.on("presence:update", ({ user_id: id, is_online: isOnline }) => {
    const friend = document.querySelector(`[data-presence-user="${id}"] .online-dot`);
    if (friend) friend.classList.toggle("is-offline", !isOnline);
    const peer = document.querySelector(`[data-peer-presence="${id}"]`);
    if (peer) peer.textContent = isOnline ? "متصل الآن" : "غير متصل";
  });
})();
