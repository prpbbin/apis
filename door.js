(function () {
  var form = document.querySelector("form"), field = document.querySelector("input"), says = document.querySelector("output");
  var ru = document.documentElement.lang === "ru", up = ru ? "../" : "", text = new TextEncoder(), S = crypto.subtle;
  var talk = ru ? ["Дверь открывается. Возьмите это. Распакуйте в rooms/", "Верно. Но час ещё не пришёл. Эта дверь откроется в день ", "Ничего не движется.", "Эту дверь заклинило. Есть другая: python3 door.py"]
    : ["The door opens. Take this. Unpack it in rooms/", "True. But the hour has not come. This door opens on day ", "Nothing moves.", "This door is stuck. Use the other one: python3 door.py"];
  function derive(secret, salt, rounds, bytes) {
    return S.importKey("raw", secret, "PBKDF2", false, ["deriveBits"]).then(function (k) {
      return S.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: rounds }, k, bytes * 8);
    }).then(function (b) { return new Uint8Array(b); });
  }
  async function same(key, tail, mark) {
    var t = text.encode("mark" + tail), p = new Uint8Array(key.length + t.length); p.set(key); p.set(t, key.length);
    var m = new Uint8Array(await S.digest("SHA-256", p));
    return m.every(function (b, i) { return b === mark[i]; });
  }
  async function lift(key, body) {
    for (var p = 0, c = 0; p < body.length; p += 1048576, c++) {
      var part = body.subarray(p, p + 1048576), pad = await derive(key, text.encode(String(c)), 1, part.length);
      for (var j = 0; j < part.length; j++) part[j] ^= pad[j];
    }
    return body;
  }
  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var word = field.value.toUpperCase().replace(/[^A-Z0-9]/g, ""), key = null;
    says.textContent = "...";
    try {
      for (var n = 2; word && n < 12; n++) {
        var r = await fetch(up + "sealed/" + n, { cache: "no-store" });
        if (!r.ok) continue;
        var d = new Uint8Array(await r.arrayBuffer());
        if (!key) key = await derive(text.encode(word), d.subarray(0, 16), 2000000, 32);
        if (!await same(key, String(n), d.subarray(16, 48))) continue;
        var room = await lift(key, d.subarray(48));
        if (String.fromCharCode(room[0], room[1], room[2], room[3]) === "wait") {
          var h = await fetch(up + "hours/" + n, { cache: "no-store" }), k = h.ok ? ((await h.text()).trim().match(/^[0-9a-f]{32}$/) || [""])[0] : "";
          k = new Uint8Array((k.match(/../g) || []).map(function (x) { return parseInt(x, 16); }));
          if (!await same(k, "", room.subarray(5, 37))) { says.textContent = talk[1] + room[4] + "."; return; }
          room = await lift(k, room.subarray(37));
        }
        var a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([room], { type: "application/zip" }));
        a.download = n + ".zip"; a.textContent = talk[0] + n + "/"; says.textContent = ""; says.appendChild(a); return;
      }
    } catch (x) { says.textContent = talk[3]; return; }
    says.textContent = talk[2];
  });
})();
