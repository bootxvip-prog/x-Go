(() => {
  const socket = window.xGoSocket;
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  const conversationId = Number(document.querySelector('meta[name="conversation-id"]')?.content);
  const panel = document.getElementById("call-panel");
  if (!socket || !csrfToken || !panel) return;

  const elements = Object.fromEntries(
    ["status", "error", "accept", "reject", "end", "mute", "camera", "flip",
      "share", "fullscreen", "media", "local", "remote", "audio", "timer", "chatLink"]
      .map((name) => [name, document.getElementById({
        status: "call-status", error: "call-error", accept: "accept-call",
        reject: "reject-call", end: "end-call", mute: "mute-call",
        camera: "camera-call", flip: "flip-camera", share: "share-screen",
        fullscreen: "fullscreen-call", media: "call-media", local: "local-video",
        remote: "remote-video", audio: "remote-audio", timer: "call-timer",
        chatLink: "call-chat-link",
      }[name])]),
  );
  const iceServers = [{ urls: "stun:stun.l.google.com:19302" }];
  let callId = null;
  let callKind = null;
  let peerConnection = null;
  let localStream = null;
  let cameraTrack = null;
  let screenTrack = null;
  let pendingSignals = [];
  let pendingCandidates = [];
  let ringTimeout = null;
  let timerInterval = null;
  let answeredAt = null;
  let audioMuted = false;
  let cameraEnabled = true;
  let facingMode = "user";
  let incoming = false;

  const showError = (text) => {
    elements.error.textContent = text;
  };
  const show = (element, visible) => {
    element.hidden = !visible;
  };
  const closeMedia = () => {
    if (peerConnection) peerConnection.close();
    peerConnection = null;
    if (localStream) localStream.getTracks().forEach((track) => track.stop());
    localStream = null;
    cameraTrack = null;
    screenTrack = null;
    elements.local.srcObject = null;
    elements.remote.srcObject = null;
    elements.audio.srcObject = null;
    show(elements.media, false);
  };
  const reset = () => {
    window.clearTimeout(ringTimeout);
    window.clearInterval(timerInterval);
    closeMedia();
    callId = null;
    callKind = null;
    pendingSignals = [];
    pendingCandidates = [];
    answeredAt = null;
    incoming = false;
    audioMuted = false;
    cameraEnabled = true;
    elements.status.textContent = "";
    elements.error.textContent = "";
    elements.timer.textContent = "";
    elements.chatLink.hidden = true;
    ["accept", "reject", "end", "mute", "camera", "flip", "share", "fullscreen"]
      .forEach((name) => show(elements[name], false));
    panel.hidden = true;
  };
  const showCallControls = () => {
    show(elements.end, true);
    show(elements.mute, true);
    show(elements.camera, callKind === "video");
    show(elements.flip, callKind === "video" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent));
    show(elements.share, callKind === "video" && Boolean(navigator.mediaDevices?.getDisplayMedia));
    show(elements.fullscreen, callKind === "video");
  };
  const startTimer = () => {
    if (answeredAt) return;
    answeredAt = Date.now();
    timerInterval = window.setInterval(() => {
      const seconds = Math.floor((Date.now() - answeredAt) / 1000);
      elements.timer.textContent = `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
    }, 1000);
  };
  const emitSignal = (signal) => {
    if (!callId) return;
    socket.emit("call:signal", { call_id: callId, signal, csrf_token: csrfToken });
  };
  const createPeerConnection = async () => {
    if (peerConnection) return;
    peerConnection = new RTCPeerConnection({ iceServers });
    peerConnection.onicecandidate = (event) => {
      if (event.candidate) emitSignal({ type: "candidate", candidate: event.candidate.toJSON() });
    };
    peerConnection.ontrack = (event) => {
      const [stream] = event.streams;
      if (callKind === "video") {
        elements.remote.srcObject = stream;
        show(elements.remote, true);
        show(elements.audio, false);
      } else {
        elements.audio.srcObject = stream;
      }
      show(elements.media, true);
    };
    peerConnection.onconnectionstatechange = () => {
      if (peerConnection?.connectionState === "connected") {
        startTimer();
        elements.status.textContent = "المكالمة متصلة";
      } else if (["failed", "closed"].includes(peerConnection?.connectionState)) {
        showError("انقطع اتصال المكالمة.");
      }
    };
    for (const track of localStream.getTracks()) {
      peerConnection.addTrack(track, localStream);
    }
    if (callKind === "video") {
      elements.local.srcObject = localStream;
      show(elements.media, true);
    }
  };
  const processSignal = async (signal) => {
    if (!peerConnection || !signal || typeof signal !== "object") {
      pendingSignals.push(signal);
      return;
    }
    try {
      if (signal.type === "offer") {
        await peerConnection.setRemoteDescription(signal);
        const answer = await peerConnection.createAnswer();
        await peerConnection.setLocalDescription(answer);
        emitSignal(peerConnection.localDescription.toJSON());
        for (const candidate of pendingCandidates) await peerConnection.addIceCandidate(candidate);
        pendingCandidates = [];
      } else if (signal.type === "answer") {
        await peerConnection.setRemoteDescription(signal);
        for (const candidate of pendingCandidates) await peerConnection.addIceCandidate(candidate);
        pendingCandidates = [];
      } else if (signal.type === "candidate" && signal.candidate) {
        if (peerConnection.remoteDescription) {
          await peerConnection.addIceCandidate(signal.candidate);
        } else {
          pendingCandidates.push(signal.candidate);
        }
      }
    } catch (error) {
      showError(`تعذر إعداد الاتصال: ${error.message}`);
    }
  };
  const acquireMedia = async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      throw new Error("المتصفح لا يدعم الكاميرا والميكروفون. استخدم اتصال HTTPS.");
    }
    try {
      localStream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: callKind === "video" ? { facingMode } : false,
      });
      cameraTrack = localStream.getVideoTracks()[0] || null;
    } catch (error) {
      if (error.name === "NotAllowedError" || error.name === "SecurityError") {
        throw new Error("يرجى السماح للمتصفح باستخدام الكاميرا والميكروفون من إعدادات الموقع.");
      }
      throw new Error("تعذر تشغيل الكاميرا أو الميكروفون. تحقق من توصيلهما وعدم استخدامهما في تطبيق آخر.");
    }
  };
  const endLocally = (message) => {
    if (message) elements.status.textContent = message;
    closeMedia();
    window.setTimeout(reset, message ? 2200 : 0);
  };

  document.getElementById("start-audio-call")?.addEventListener("click", () => startCall("audio"));
  document.getElementById("start-video-call")?.addEventListener("click", () => startCall("video"));

  async function startCall(kind) {
    if (!conversationId || callId) return;
    callKind = kind;
    incoming = false;
    panel.hidden = false;
    elements.status.textContent = "جارٍ الاتصال...";
    try {
      await acquireMedia();
      socket.emit("call:start", { conversation_id: conversationId, kind, csrf_token: csrfToken }, async (result) => {
        if (!result?.ok) {
          endLocally(result?.error || "تعذر بدء المكالمة.");
          return;
        }
        callId = result.call_id;
        showCallControls();
        ringTimeout = window.setTimeout(() => {
          if (callId && !answeredAt) {
            socket.emit("call:missed", { call_id: callId, csrf_token: csrfToken });
            endLocally("لم يتم الرد على المكالمة.");
          }
        }, 45000);
        try {
          await createPeerConnection();
          const offer = await peerConnection.createOffer();
          await peerConnection.setLocalDescription(offer);
          emitSignal(peerConnection.localDescription.toJSON());
          elements.status.textContent = "يرن...";
        } catch (error) {
          showError(`تعذر بدء المكالمة: ${error.message}`);
          socket.emit("call:end", { call_id: callId, csrf_token: csrfToken });
          endLocally();
        }
      });
    } catch (error) {
      endLocally(error.message);
    }
  }

  socket.on("call:incoming", (call) => {
    if (callId) return;
    callId = call.call_id;
    callKind = call.kind;
    incoming = true;
    panel.hidden = false;
    elements.status.textContent = `مكالمة ${callKind === "video" ? "فيديو" : "صوتية"} واردة من ${call.caller_name}`;
    elements.chatLink.href = `/chat/${call.conversation_id}`;
    elements.chatLink.hidden = false;
    show(elements.accept, true);
    show(elements.reject, true);
  });
  socket.on("call:signal", ({ call_id: incomingId, signal }) => {
    if (incomingId === callId) processSignal(signal);
  });
  socket.on("call:accepted", ({ call_id: acceptedId }) => {
    if (acceptedId !== callId) return;
    window.clearTimeout(ringTimeout);
    elements.status.textContent = "تم الرد، جارٍ ربط المكالمة...";
    startTimer();
  });
  socket.on("call:rejected", ({ call_id: rejectedId }) => {
    if (rejectedId === callId) endLocally("تم رفض المكالمة.");
  });
  socket.on("call:missed", ({ call_id: missedId, message }) => {
    if (missedId === callId) endLocally(message || "مكالمة فائتة.");
  });
  socket.on("call:ended", ({ call_id: endedId }) => {
    if (endedId === callId) endLocally("انتهت المكالمة.");
  });

  elements.accept.addEventListener("click", async () => {
    if (!callId) return;
    show(elements.accept, false);
    show(elements.reject, false);
    elements.status.textContent = "جارٍ تشغيل أجهزة الاتصال...";
    try {
      await acquireMedia();
      const result = await new Promise((resolve) => {
        socket.emit("call:answer", { call_id: callId, csrf_token: csrfToken }, resolve);
      });
      if (!result?.ok) throw new Error("انتهت صلاحية المكالمة.");
      showCallControls();
      startTimer();
      const queued = pendingSignals;
      pendingSignals = [];
      for (const signal of queued) await processSignal(signal);
      elements.status.textContent = "جارٍ ربط المكالمة...";
    } catch (error) {
      showError(error.message);
      socket.emit("call:reject", { call_id: callId, csrf_token: csrfToken });
      endLocally();
    }
  });
  elements.reject.addEventListener("click", () => {
    if (callId) socket.emit("call:reject", { call_id: callId, csrf_token: csrfToken });
    endLocally();
  });
  elements.end.addEventListener("click", () => {
    if (callId) socket.emit("call:end", { call_id: callId, csrf_token: csrfToken });
    endLocally();
  });
  elements.mute.addEventListener("click", () => {
    audioMuted = !audioMuted;
    localStream?.getAudioTracks().forEach((track) => { track.enabled = !audioMuted; });
    elements.mute.textContent = audioMuted ? "تشغيل الصوت" : "كتم الصوت";
  });
  elements.camera.addEventListener("click", () => {
    cameraEnabled = !cameraEnabled;
    cameraTrack && (cameraTrack.enabled = cameraEnabled);
    elements.camera.textContent = cameraEnabled ? "إيقاف الكاميرا" : "تشغيل الكاميرا";
  });
  elements.flip.addEventListener("click", async () => {
    if (!cameraTrack || !localStream) return;
    facingMode = facingMode === "user" ? "environment" : "user";
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode }, audio: false });
      const newTrack = stream.getVideoTracks()[0];
      await peerConnection.getSenders().find((sender) => sender.track?.kind === "video")?.replaceTrack(newTrack);
      localStream.removeTrack(cameraTrack);
      cameraTrack.stop();
      cameraTrack = newTrack;
      localStream.addTrack(newTrack);
      elements.local.srcObject = localStream;
    } catch {
      facingMode = facingMode === "user" ? "environment" : "user";
      showError("تعذر تبديل الكاميرا.");
    }
  });
  elements.share.addEventListener("click", async () => {
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({ video: true });
      screenTrack = stream.getVideoTracks()[0];
      const sender = peerConnection.getSenders().find((item) => item.track?.kind === "video");
      if (!sender || !screenTrack) throw new Error("تعذرت مشاركة الشاشة.");
      await sender.replaceTrack(screenTrack);
      screenTrack.onended = async () => {
        if (cameraTrack && sender) await sender.replaceTrack(cameraTrack);
        screenTrack = null;
      };
    } catch (error) {
      showError(error.message || "لم يتم السماح بمشاركة الشاشة.");
    }
  });
  elements.fullscreen.addEventListener("click", async () => {
    try {
      await panel.requestFullscreen();
    } catch {
      showError("تعذر تفعيل وضع ملء الشاشة.");
    }
  });
})();
