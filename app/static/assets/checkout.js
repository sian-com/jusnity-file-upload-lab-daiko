/* LAB_CHECKOUT_ASSET v1 : 教材用の決済画面スクリプト（架空）。入力値はどこにも送信しない。 */
(function () {
  "use strict";
  var form = document.getElementById("lab-checkout-form");
  if (!form) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var num = (document.getElementById("card-number").value || "").replace(/\s+/g, "");
    var msg = document.getElementById("lab-checkout-message");
    if (/^[0-9]{12,19}$/.test(num)) {
      msg.textContent = "教材のため決済は行いません（入力値はどこにも送信していません）。";
    } else {
      msg.textContent = "カード番号の形式を確認してください（実在のカード番号は入力しないでください）。";
    }
  });
})();
