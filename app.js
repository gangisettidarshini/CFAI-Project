const refreshButton = document.querySelector("#refreshTime");

if (refreshButton) {
    refreshButton.addEventListener("click", () => {
        const now = new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
        });
        refreshButton.textContent = `Updated ${now}`;
        setTimeout(() => {
            window.location.reload();
        }, 450);
    });
}
