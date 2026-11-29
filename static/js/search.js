(() => {
  const input = document.getElementById("user-search-input");
  const results = document.getElementById("user-suggestions");
  if (!input || !results) return;

  let debounceTimer;
  let activeRequest;

  function render(items) {
    results.replaceChildren();
    for (const item of items) {
      const link = document.createElement("a");
      link.className = "suggestion-item";
      link.href = item.chat_url || item.profile_url;
      link.setAttribute("role", "option");
      if (item.avatar_url) {
        const avatar = document.createElement("img");
        avatar.className = "avatar";
        avatar.src = item.avatar_url;
        avatar.alt = "";
        link.append(avatar);
      } else {
        const avatar = document.createElement("span");
        avatar.className = "avatar";
        avatar.textContent = item.display_name.slice(0, 1);
        link.append(avatar);
      }
      const details = document.createElement("span");
      details.className = "suggestion-copy";
      const name = document.createElement("strong");
      name.textContent = item.display_name;
      const username = document.createElement("small");
      username.textContent = `@${item.username}`;
      details.append(name, username);
      link.append(details);
      if (item.chat_url) {
        const action = document.createElement("span");
        action.className = "suggestion-action";
        action.textContent = "مراسلة";
        link.append(action);
      }
      results.append(link);
    }
    results.hidden = items.length === 0;
  }

  input.addEventListener("input", () => {
    window.clearTimeout(debounceTimer);
    activeRequest?.abort();
    const query = input.value.trim();
    if (!query) {
      results.replaceChildren();
      results.hidden = true;
      return;
    }
    debounceTimer = window.setTimeout(async () => {
      activeRequest = new AbortController();
      try {
        const response = await fetch(`/users/suggest?q=${encodeURIComponent(query)}`, {
          headers: { Accept: "application/json" },
          signal: activeRequest.signal,
        });
        if (!response.ok) throw new Error("تعذر البحث عن المستخدمين.");
        const payload = await response.json();
        render(payload.results);
      } catch (error) {
        if (error.name !== "AbortError") {
          results.replaceChildren();
          results.hidden = true;
          console.error(error);
        }
      }
    }, 180);
  });

  document.addEventListener("click", (event) => {
    if (!results.contains(event.target) && event.target !== input) results.hidden = true;
  });
  input.addEventListener("focus", () => {
    if (results.childElementCount > 0) results.hidden = false;
  });
})();
