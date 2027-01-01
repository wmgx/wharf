(function () {
  "use strict";
  function supported() {
    return (
      window.isSecureContext &&
      typeof window.PublicKeyCredential === "function" &&
      !!navigator.credentials &&
      typeof navigator.credentials.get === "function" &&
      typeof navigator.credentials.create === "function"
    );
  }
  function b64uToBuf(s) {
    var pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  async function postJson(url, body, method) {
    var resp = await fetch(url, {
      method: method || "POST",
      headers: body !== undefined ? { "Content-Type": "application/json" } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
    });
    var text = await resp.text();
    var data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {}
    }
    if (!resp.ok) {
      throw new Error((data && data.message) || "请求失败（HTTP " + resp.status + "）");
    }
    return data;
  }
  function errMsg(e) {
    if (e && e.name === "NotAllowedError") return "已取消或设备未完成验证";
    if (e && e.name === "InvalidStateError") return "该设备已注册过此通行密钥";
    if (e && e.name === "SecurityError") return "当前域名不支持通行密钥";
    return e && e.message ? e.message : "操作失败";
  }
  function formatTime(ms) {
    if (ms === null || ms === undefined) return "未使用";
    try {
      return new Date(ms).toLocaleString("zh-CN");
    } catch (_) {
      return String(ms);
    }
  }

  var loginBox = document.getElementById("pk-login-box");
  if (loginBox && supported()) {
    loginBox.hidden = false;
    var btn = document.getElementById("pk-login-btn");
    var errEl = document.getElementById("pk-err");
    btn.addEventListener("click", async function () {
      btn.disabled = true;
      if (errEl) {
        errEl.hidden = true;
        errEl.textContent = "";
      }
      try {
        var next = loginBox.getAttribute("data-next") || "";
        var started = await postJson("/gate/auth/passkey/begin", { next: next });
        var pk = started.options.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        if (Array.isArray(pk.allowCredentials)) {
          pk.allowCredentials = pk.allowCredentials.map(function (c) {
            return Object.assign({}, c, { id: b64uToBuf(c.id) });
          });
        }
        var cred = await navigator.credentials.get({ publicKey: pk });
        if (!cred) throw new Error("未获取到通行密钥");
        var r = cred.response;
        var finished = await postJson("/gate/auth/passkey/finish", {
          challenge_id: started.challenge_id,
          credential: {
            id: cred.id,
            rawId: bufToB64u(cred.rawId),
            type: cred.type,
            response: {
              authenticatorData: bufToB64u(r.authenticatorData),
              clientDataJSON: bufToB64u(r.clientDataJSON),
              signature: bufToB64u(r.signature),
              userHandle: r.userHandle ? bufToB64u(r.userHandle) : null,
            },
            extensions: {},
          },
        });
        if (
          finished &&
          typeof finished.redirect === "string" &&
          finished.redirect.startsWith("/") &&
          !finished.redirect.startsWith("//")
        ) {
          window.location.assign(finished.redirect);
        }
      } catch (e) {
        if (errEl) {
          errEl.textContent = errMsg(e);
          errEl.hidden = false;
        }
        btn.disabled = false;
      }
    });
  }

  var root = document.getElementById("pk-manage-root");
  if (root) {
    var hasTotp = root.getAttribute("data-totp") === "1";
    var listEl = document.getElementById("pk-list");
    var mErr = document.getElementById("pk-err");
    var addBox = document.getElementById("pk-add-box");
    var addToggle = document.getElementById("pk-add-toggle");
    var addForm = document.getElementById("pk-add-form");
    var addName = document.getElementById("pk-add-name");
    var addPw = document.getElementById("pk-add-pw");
    var addCode = document.getElementById("pk-add-code");
    var addSubmit = document.getElementById("pk-add-submit");
    var delForm = document.getElementById("pk-del-form");
    var delTitle = document.getElementById("pk-del-title");
    var delPw = document.getElementById("pk-del-pw");
    var delCode = document.getElementById("pk-del-code");
    var delCancel = document.getElementById("pk-del-cancel");
    var delSubmit = document.getElementById("pk-del-submit");
    var deletingId = null;

    if (hasTotp) {
      addCode.hidden = false;
      addCode.required = true;
      delCode.hidden = false;
      delCode.required = true;
    }
    if (supported()) addBox.hidden = false;

    function showErr(msg) {
      if (!msg) {
        mErr.hidden = true;
        mErr.textContent = "";
        return;
      }
      mErr.textContent = msg;
      mErr.hidden = false;
    }

    async function loadList() {
      showErr("");
      try {
        var rows = await postJson("/gate/passkeys/list", undefined, "GET");
        listEl.textContent = "";
        if (!rows || rows.length === 0) {
          var empty = document.createElement("p");
          empty.className = "meta";
          empty.textContent = "暂无通行密钥";
          listEl.appendChild(empty);
          return;
        }
        rows.forEach(function (item) {
          var card = document.createElement("div");
          card.style.cssText =
            "border:1px solid #e5e7eb;border-radius:8px;padding:10px 12px;margin-bottom:8px;";
          var title = document.createElement("div");
          title.style.cssText = "font-size:14px;font-weight:600;color:#111827;";
          title.textContent = item.name;
          var meta = document.createElement("div");
          meta.className = "meta";
          meta.style.marginTop = "4px";
          var mismatch = item.rp_id !== window.location.hostname ? " · 域名不匹配" : "";
          meta.textContent =
            item.rp_id + mismatch + " · 最近使用：" + formatTime(item.last_used_at);
          var ops = document.createElement("div");
          ops.style.cssText = "display:flex;gap:8px;margin-top:8px;";
          var renameBtn = document.createElement("button");
          renameBtn.type = "button";
          renameBtn.textContent = "重命名";
          renameBtn.style.cssText =
            "width:auto;padding:5px 10px;font-size:12px;background:#fff;color:#111827;border:1px solid #d1d5db;";
          renameBtn.addEventListener("click", async function () {
            var next = window.prompt("新名称", item.name);
            if (!next || !next.trim() || next.trim() === item.name) return;
            try {
              await postJson(
                "/gate/passkeys/" + encodeURIComponent(item.id),
                { name: next.trim() },
                "PUT"
              );
              await loadList();
            } catch (e) {
              showErr(errMsg(e));
            }
          });
          var delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.textContent = "删除";
          delBtn.style.cssText =
            "width:auto;padding:5px 10px;font-size:12px;background:#fff;color:#b91c1c;border:1px solid #fecaca;";
          delBtn.addEventListener("click", function () {
            deletingId = item.id;
            delTitle.textContent = "删除通行密钥：" + item.name;
            delPw.value = "";
            delCode.value = "";
            delForm.hidden = false;
            delPw.focus();
          });
          ops.appendChild(renameBtn);
          ops.appendChild(delBtn);
          card.appendChild(title);
          card.appendChild(meta);
          card.appendChild(ops);
          listEl.appendChild(card);
        });
      } catch (e) {
        showErr(errMsg(e));
      }
    }

    addToggle.addEventListener("click", function () {
      addForm.hidden = !addForm.hidden;
      if (!addForm.hidden) addName.focus();
    });
    addForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      addSubmit.disabled = true;
      showErr("");
      try {
        var started = await postJson("/gate/passkeys/register/begin", {
          name: addName.value.trim(),
          password: addPw.value,
          code: hasTotp ? addCode.value.trim() : "",
        });
        var pk = started.options.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.user.id = b64uToBuf(pk.user.id);
        if (Array.isArray(pk.excludeCredentials)) {
          pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
            return Object.assign({}, c, { id: b64uToBuf(c.id) });
          });
        }
        var cred = await navigator.credentials.create({ publicKey: pk });
        if (!cred) throw new Error("未获取到通行密钥");
        var r = cred.response;
        var transports =
          typeof r.getTransports === "function" ? r.getTransports() : undefined;
        await postJson("/gate/passkeys/register/finish", {
          challenge_id: started.challenge_id,
          credential: {
            id: cred.id,
            rawId: bufToB64u(cred.rawId),
            type: cred.type,
            response: {
              attestationObject: bufToB64u(r.attestationObject),
              clientDataJSON: bufToB64u(r.clientDataJSON),
              transports: transports,
            },
            extensions: {},
          },
        });
        addName.value = "";
        addPw.value = "";
        addCode.value = "";
        addForm.hidden = true;
        await loadList();
      } catch (e) {
        showErr(errMsg(e));
      } finally {
        addSubmit.disabled = false;
      }
    });

    delCancel.addEventListener("click", function () {
      deletingId = null;
      delForm.hidden = true;
    });
    delForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (!deletingId) return;
      delSubmit.disabled = true;
      showErr("");
      try {
        await postJson(
          "/gate/passkeys/" + encodeURIComponent(deletingId) + "/delete",
          {
            password: delPw.value,
            code: hasTotp ? delCode.value.trim() : "",
          }
        );
        deletingId = null;
        delPw.value = "";
        delCode.value = "";
        delForm.hidden = true;
        await loadList();
      } catch (e) {
        showErr(errMsg(e));
      } finally {
        delSubmit.disabled = false;
      }
    });

    loadList();
  }
})();
