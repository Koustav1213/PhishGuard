
document.addEventListener("DOMContentLoaded", function () {

    console.log("PhishGuard dashboard loaded successfully.");

    const urlInput = document.getElementById("url");

    if (urlInput) {
        urlInput.addEventListener("input", function () {
            urlInput.classList.remove("input-error");
        });
    }

});
