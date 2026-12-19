
    (function () {
      var form = document.querySelector(".hero-check");
      if (!form) return;
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var host = (document.getElementById("heroHost").value || "").trim();
        location.href = "/free-scan.html" + (host ? "?host=" + encodeURIComponent(host) : "");
      });
    })();
  
