// Privatni podaci: u memoriji samo dok je nalog otključan.
const privateFields = {
    seasonSettings: "settings",
    seasonEarnings: "earnings",
    seasonShifts: "shifts"
};
const VAULT_ITERATIONS = 600000;
const MIN_PASSWORD_LENGTH = 4;
let privateData = null;
let vaultKey = null;
let activeAccount = null;
let storedAccountRaw = localStorage.getItem("seasonAccount");
let vaultBusy = false;

function getPrivateItem(name) {
    if (!privateData || !Object.hasOwn(privateFields, name)) return null;
    return JSON.stringify(privateData[privateFields[name]]);
}

function readLegacyData() {
    return {
        version: 1,
        settings: JSON.parse(localStorage.getItem("seasonSettings") || "{}"),
        earnings: JSON.parse(localStorage.getItem("seasonEarnings") || "[]"),
        shifts: JSON.parse(localStorage.getItem("seasonShifts") || "{}")
    };
}

function removeLegacyData() {
    for (const name of Object.keys(privateFields)) {
        localStorage.removeItem(name);
    }
}

async function deriveVaultKey(secret, salt) {
    const material = await crypto.subtle.importKey(
        "raw", new TextEncoder().encode(secret), "PBKDF2", false, ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: VAULT_ITERATIONS, hash: "SHA-256" },
        material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
}

function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    }
    return btoa(binary);
}

function base64ToBytes(value) {
    return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

function validBytes(value, length) {
    return Array.isArray(value) && value.length === length &&
        value.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
}

function validEnvelope(vault) {
    return isBackupObject(vault) && vault.version === 2 &&
        vault.iterations === VAULT_ITERATIONS &&
        validBytes(vault.salt, 16) && validBytes(vault.iv, 12) &&
        typeof vault.ciphertext === "string" &&
        vault.ciphertext.length > 0 && vault.ciphertext.length <= 12000000;
}

function vaultAAD() {
    return new TextEncoder().encode("Dnevnik sezone 26/27|vault|v2|PBKDF2-SHA256|AES-256-GCM");
}

async function encryptVault(data, key, salt) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: vaultAAD(), tagLength: 128 },
        key, new TextEncoder().encode(JSON.stringify(data))
    );
    return {
        version: 2, iterations: VAULT_ITERATIONS,
        salt: Array.from(salt), iv: Array.from(iv),
        ciphertext: bytesToBase64(new Uint8Array(ciphertext))
    };
}

async function decryptVault(vault, key) {
    if (!validEnvelope(vault)) throw new Error("Nepoznat ili oštećen format šifrovanih podataka.");
    const bytes = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: new Uint8Array(vault.iv), additionalData: vaultAAD(), tagLength: 128 },
        key, base64ToBytes(vault.ciphertext)
    );
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!isValidBackup(data)) throw new Error("Neispravna evidencija; postojeći podaci nisu izmijenjeni.");
    return data;
}

function writeAccount(record) {
    if (localStorage.getItem("seasonAccount") !== storedAccountRaw) {
        throw new Error("Podaci su promijenjeni u drugom prozoru. Ponovo učitaj aplikaciju.");
    }
    const serialized = JSON.stringify(record);
    localStorage.setItem("seasonAccount", serialized);
    storedAccountRaw = serialized;
    activeAccount = record;
}

async function createOrMigrateAccount(name, secret, data) {
    if (!isValidBackup(data)) {
        throw new Error("Stara evidencija ima neispravan zapis. Nije obrisana; sačuvaj sigurnosnu kopiju.");
    }
    const authSalt = crypto.getRandomValues(new Uint8Array(16));
    const dataSalt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPassword(secret, authSalt);
    const key = await deriveVaultKey(secret, dataSalt);
    const vault = await encryptVault(data, key, dataSalt);
    // Provjeri dešifrovanje prije zamjene stare evidencije.
    await decryptVault(vault, key);
    writeAccount({ username: name, salt: Array.from(authSalt), hash, vault });
    privateData = data;
    vaultKey = key;
    removeLegacyData();
}

async function savePrivateData(data, messageElement) {
    if (!privateData || !vaultKey || !activeAccount || vaultBusy) {
        reportSaveError(messageElement, "Sačekaj da se trenutno čuvanje završi ili se ponovo prijavi.");
        return false;
    }

    vaultBusy = true;
    try {
        if (!isValidBackup(data)) throw new Error("Neispravni podaci. Prethodna evidencija nije zamijenjena.");
        const vault = await encryptVault(data, vaultKey, new Uint8Array(activeAccount.vault.salt));
        writeAccount({ ...activeAccount, vault });
        privateData = data;
        return true;
    } catch (error) {
        console.error(error);
        reportSaveError(messageElement, "Čuvanje nije uspjelo. Provjeri prostor i pokušaj ponovo. " + error.message);
        return false;
    } finally {
        vaultBusy = false;
    }
}

async function savePrivateItem(name, value, messageElement) {
    if (!Object.hasOwn(privateFields, name) || !privateData) {
        reportSaveError(messageElement, "Prvo se prijavi.");
        return false;
    }
    return savePrivateData({ ...privateData, [privateFields[name]]: value }, messageElement);
}

function reportSaveError(element, message) {
    if (element) element.textContent = message;
    else alert(message);
}

function unlockInterface() {
    rememberUsername();
    loginError.textContent = "";
    password.value = "";
    loginContainer.hidden = true;
    homePage.hidden = false;
    document.body.classList.add("home-mode");
    loadSettings();
    showMonth();
    showEarningsHistory();
    renderCalendar();
}

// Dodatni prozor za novu lozinku pri migraciji ili lozinku starog backupa.
// Polja su maskirana, a lozinka se ne čuva.
function requestVaultPassword(title, detail, confirmNew = false) {
    return new Promise((resolve) => {
        const dialog = document.createElement("dialog");
        dialog.style.cssText = "width:min(390px,calc(100% - 32px));padding:20px;border:1px solid #D3C2E7;border-radius:18px;background:#FAF7FC;color:#594568;box-sizing:border-box;";
        const form = document.createElement("form");
        form.style.cssText = "display:flex;flex-direction:column;gap:12px;";
        const heading = document.createElement("h2");
        heading.textContent = title;
        heading.style.margin = "0";
        const info = document.createElement("p");
        info.textContent = detail;
        info.style.margin = "0";

        function field(labelText, autocomplete) {
            const label = document.createElement("label");
            label.textContent = labelText;
            label.style.cssText = "display:flex;flex-direction:column;gap:6px;";
            const input = document.createElement("input");
            input.type = "password";
            input.required = true;
            input.autocomplete = autocomplete;
            input.style.cssText = "width:100%;font:inherit;padding:10px;border:1px solid #D3C2E7;border-radius:10px;box-sizing:border-box;";
            label.appendChild(input);
            form.appendChild(label);
            return input;
        }

        form.append(heading, info);
        const secret = field(confirmNew ? "Nova lozinka" : "Lozinka sigurnosne kopije", confirmNew ? "new-password" : "off");
        let confirmation = null;
        if (confirmNew) {
            secret.minLength = MIN_PASSWORD_LENGTH;
            confirmation = field("Ponovi novu lozinku", "new-password");
        }
        const message = document.createElement("p");
        message.style.cssText = "margin:0;color:#A34D65;";
        const accept = document.createElement("button");
        accept.type = "submit";
        accept.textContent = "Potvrdi";
        accept.style.cssText = "background:#8972A5;color:white;border:0;border-radius:10px;padding:12px;font:inherit;";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.textContent = "Odustani";
        cancel.style.cssText = "background:#E1D5F0;color:#594568;border:0;border-radius:10px;padding:10px;font:inherit;";
        form.append(message, accept, cancel);
        dialog.appendChild(form);
        document.body.appendChild(dialog);

        let settled = false;
        function finish(value) {
            if (settled) return;
            settled = true;
            secret.value = "";
            if (confirmation) confirmation.value = "";
            dialog.close();
            dialog.remove();
            resolve(value);
        }
        form.addEventListener("submit", function(event) {
            event.preventDefault();
            if (confirmNew && (secret.value.length < MIN_PASSWORD_LENGTH || secret.value !== confirmation.value)) {
                message.textContent = "Lozinka mora imati najmanje 4 karakterai oba unosa moraju biti ista.";
                return;
            }
            finish(secret.value);
        });
        cancel.addEventListener("click", () => finish(null));
        dialog.addEventListener("cancel", event => { event.preventDefault(); finish(null); });
        dialog.showModal();
        secret.focus();
    });
}

// Ako drugi otvoreni tab promijeni nalog, ne radimo sa zastarjelim podacima.
window.addEventListener("storage", function(event) {
    if (event.key === "seasonAccount" && event.newValue !== storedAccountRaw) {
        privateData = null;
        vaultKey = null;
        activeAccount = null;
        location.reload();
    }
});



// 1. Pristupanje HTML elementima

const loginForm = document.getElementById("login-form");
const username = document.getElementById("username");
const password = document.getElementById("password");
const remember = document.getElementById("remember");
const loginError = document.getElementById("login-error");
const loginButton = document.querySelector(".login-btn");
const loginContainer = document.querySelector(".login-container");
const homePage = document.getElementById("home-page");


// 2. Provjera da li nalog postoji

const account = localStorage.getItem("seasonAccount");
const isFirstRun = account === null;


// 3. Prilagođavanje forme

if (isFirstRun) {
    loginButton.textContent = "Kreiraj nalog";
    password.placeholder = "Najmanje 12 karaktera";
    password.minLength = MIN_PASSWORD_LENGTH;
} else {
    loginButton.textContent = "Prijavi se";
}


// 4. Učitavanje zapamćenog korisničkog imena

const savedUsername = localStorage.getItem("savedUsername");

if (savedUsername !== null) {
    username.value = savedUsername;
    remember.checked = true;
}


// 5. Funkcija za hashiranje lozinke

async function hashPassword(password, salt) {

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const hash = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 600000,
            hash: "SHA-256"
        },
        key,
        256
    );

    return Array.from(new Uint8Array(hash));
}


// 6. Funkcija Zapamti me

function rememberUsername() {
    if (remember.checked) {
        localStorage.setItem("savedUsername", username.value.trim());
    } else {
        localStorage.removeItem("savedUsername");
        username.value = "";
    }
}


// 7. Obrada forme: provjera naloga i otključavanje šifrovane evidencije.
loginForm.addEventListener("submit", async function(event) {
    event.preventDefault();
    loginError.textContent = "";
    if (loginButton.disabled) return;

    const enteredUsername = username.value.trim();
    const enteredPassword = password.value;
    if (!enteredUsername || !enteredPassword) {
        loginError.textContent = "Unesi korisničko ime i lozinku!";
        return;
    }
    if (!window.isSecureContext || !crypto.subtle) {
        loginError.textContent = "Otvori aplikaciju preko localhosta ili HTTPS adrese.";
        return;
    }

    loginButton.disabled = true;
    try {
        if (isFirstRun) {
            if (enteredPassword.length < MIN_PASSWORD_LENGTH) {
                loginError.textContent = "Lozinka mora imati najmanje 12 karaktera!";
                return;
            }
            // Početak novog lokalnog naloga. Ako postoje stari lokalni zapisi,
            // ne gubimo ih: prvo se šifruju, pa uklanjaju iz starog spremišta.
            await createOrMigrateAccount(enteredUsername, enteredPassword, readLegacyData());
        } else {
            const savedAccount = JSON.parse(account);
            const enteredHash = await hashPassword(enteredPassword, new Uint8Array(savedAccount.salt));
            if (enteredUsername !== savedAccount.username ||
                JSON.stringify(enteredHash) !== JSON.stringify(savedAccount.hash)) {
                loginError.textContent = "Pogrešno korisničko ime ili lozinka!";
                password.value = "";
                return;
            }

            if (Object.hasOwn(savedAccount, "vault")) {
                if (!validEnvelope(savedAccount.vault)) {
                    throw new Error("Šifrovana evidencija je oštećena ili nepoznatog formata.");
                }
                const key = await deriveVaultKey(enteredPassword, new Uint8Array(savedAccount.vault.salt));
                const data = await decryptVault(savedAccount.vault, key);
                // Uspješno dešifrovanje, tek sada otključavamo podatke.
                vaultKey = key;
                privateData = data;
                activeAccount = savedAccount;
                removeLegacyData();
            } else {
                let newPassword = enteredPassword;
                if (enteredPassword.length < MIN_PASSWORD_LENGTH) {
                    newPassword = await requestVaultPassword(
                        "Postavi jaču lozinku",
                        "Tvoji postojeći podaci će se prenijeti. Unesi i ponovi novu lozinku od najmanje 12 karaktera.",
                        true
                    );
                    if (newPassword === null) {
                        loginError.textContent = "Prenos je odgođen. Stari podaci nisu izmijenjeni.";
                        return;
                    }
                }
                await createOrMigrateAccount(enteredUsername, newPassword, readLegacyData());
            }
        }
        unlockInterface();
    } catch (error) {
        privateData = null;
        vaultKey = null;
        activeAccount = null;
        console.error(error);
        loginError.textContent = "Prijava ili zaštita podataka nije uspjela. " + error.message;
    } finally {
        loginButton.disabled = false;
    }
});


// 11. Uklanjanje greške prilikom ponovnog unosa

username.addEventListener("input", function() {
    loginError.textContent = "";
});

password.addEventListener("input", function() {
    loginError.textContent = "";
});




const settingsBtn = document.getElementById("settings-btn");
const settingsPage = document.getElementById("settings-page");

settingsBtn.addEventListener("click", function() {
    homePage.hidden = true;
    settingsPage.hidden = false;
});
const settingsBackBtn = settingsPage.querySelector(".back-btn");

settingsBackBtn.addEventListener("click", function() {
    settingsPage.hidden = true;
    homePage.hidden = false;
});


const earningsBtn = document.getElementById("earnings-btn");
const earningsPage = document.getElementById("earnings-page");

earningsBtn.addEventListener("click", function() {
    homePage.hidden = true;
    earningsPage.hidden = false;
    showEarnings();
});

const earningsBackBtn = earningsPage.querySelector(".back-btn");

earningsBackBtn.addEventListener("click", function() {
    earningsPage.hidden = true;
    homePage.hidden = false;
});

//////
const calendarBtn = document.getElementById("calendar-btn");
const calendarPage = document.getElementById("calendar-page");

calendarBtn.addEventListener("click", function() {

    homePage.hidden = true;
    calendarPage.hidden = false;

    closeShiftForm();
    renderCalendar();
    
});

const calendarBackBtn = calendarPage.querySelector(".back-btn");

calendarBackBtn.addEventListener("click", function() {
    calendarPage.hidden = true;
    homePage.hidden = false;
});


// 1. Pristupanje HTML elementima

const settingsForm = document.getElementById("settings-form");
const monthlySalary = document.getElementById("monthly-salary");
const dayRate = document.getElementById("day-rate");
const nightRate = document.getElementById("night-rate");
const rentalRate = document.getElementById("rental-rate");
const settingsMessage = document.getElementById("settings-message");


// 2. Učitavanje podešavanja

function loadSettings() {

    const savedSettings = getPrivateItem("seasonSettings");

    if (savedSettings !== null) {

        const settings = JSON.parse(savedSettings);

        monthlySalary.value = settings.monthlySalary ?? "";
        dayRate.value = settings.dayRate ?? "";
        nightRate.value = settings.nightRate ?? "";
        rentalRate.value = settings.rentalRate ?? "";
    }
}

// Podešavanja se učitavaju nakon otključavanja naloga.


// 3. Čuvanje podešavanja

settingsForm.addEventListener("submit", async function(event) {

    event.preventDefault();

    const settings = {
        monthlySalary: Number(monthlySalary.value),
        dayRate: Number(dayRate.value),
        nightRate: Number(nightRate.value),
        rentalRate: rentalRate.value === ""
            ? null
            : Number(rentalRate.value)
    };

    if (!await savePrivateItem("seasonSettings", settings, settingsMessage)) return;
    showEarnings();

    settingsMessage.textContent =
        "Podešavanja su uspješno sačuvana!";
});


// 4. Odjavljivanje

const logoutBtn = document.getElementById("logout-btn");

logoutBtn.addEventListener("click", function() {

    if (vaultBusy) {
        alert("Sačekaj da se podaci sačuvaju.");
        return;
    }
    if (confirm("Da li želiš da se odjaviš?")) {
        privateData = null;
        vaultKey = null;
        activeAccount = null;
        location.reload();
    }
});

const earningsMonth = document.getElementById("earnings-month");
const prevMonthBtn = document.getElementById("prev-earnings-month");
const nextMonthBtn = document.getElementById("next-earnings-month");

const months = [
    "Januar", "Februar", "Mart", "April",
    "Maj", "Jun", "Jul", "Avgust",
    "Septembar", "Oktobar", "Novembar", "Decembar"
];

const currentDate = new Date();
currentDate.setDate(1);

function showMonth() {
    earningsMonth.textContent =
        months[currentDate.getMonth()] + " " +
        currentDate.getFullYear() + ".";

          showEarnings();
}

showMonth();

prevMonthBtn.addEventListener("click", function() {
    currentDate.setMonth(currentDate.getMonth() - 1);
    showMonth();
});

nextMonthBtn.addEventListener("click", function() {
    currentDate.setMonth(currentDate.getMonth() + 1);
    showMonth();
});

const addEarningsBtn = document.getElementById("add-earnings-btn");
const addEarningsPage = document.getElementById("add-earnings-page");

addEarningsBtn.addEventListener("click", function() {

    editingEarningId = null;

    addEarningsForm.reset();
    earningMessage.textContent = "";

    addEarningsPage.querySelector("h1").textContent = "Dodaj zaradu";

    earningsPage.hidden = true;
    addEarningsPage.hidden = false;

    setDefaultEarningDate();
});

const addEarningsBackBtn = addEarningsPage.querySelector(".back-btn");

addEarningsBackBtn.addEventListener("click", function() {

    addEarningsPage.hidden = true;

    if (editingEarningId !== null) {
        earningsHistoryPage.hidden = false;
    } else {
        earningsPage.hidden = false;
    }

    editingEarningId = null;
});

const earningDate = document.getElementById("earning-date");

function setDefaultEarningDate() {
    const today = new Date();

    const year = today.getFullYear();
    const month = String(today.getMonth() + 1).padStart(2, "0");
    const day = String(today.getDate()).padStart(2, "0");

    earningDate.value = year + "-" + month + "-" + day;
}

const earningCategory = document.getElementById("earning-category");
const earningAmount = document.getElementById("earning-amount");
const earningNote = document.getElementById("earning-note");
const earningMessage = document.getElementById("earning-message");
const addEarningsForm = document.getElementById("add-earnings-form");

addEarningsForm.addEventListener("submit", async function(event) {

    event.preventDefault();

    if (earningCategory.value === "other" &&
        earningNote.value.trim() === "") {

        earningMessage.textContent = "Unesi napomenu!";
        return;
    }

    if (!Number.isFinite(Number(earningAmount.value)) || Number(earningAmount.value) <= 0) {
        earningMessage.textContent = "Unesi iznos veći od nule!";
        return;
    }
    const earning = {
       id: editingEarningId === null ? Date.now() : editingEarningId,
        date: earningDate.value,
        category: earningCategory.value,
        amount: Number(earningAmount.value),
        note: earningNote.value.trim()
    };

    const earnings = JSON.parse(
        getPrivateItem("seasonEarnings") || "[]"
    );

   if (editingEarningId === null) {

    earnings.push(earning);

} else {

    const index = earnings.findIndex(function(item) {
        return item.id === editingEarningId;
    });

    if (index === -1) {
        earningMessage.textContent = "Zarada nije pronađena.";
        return;
    }

    earnings[index] = earning;
}

    if (!await savePrivateItem("seasonEarnings", earnings, earningMessage)) return;
    showEarnings();
    showEarningsHistory();

    addEarningsForm.reset();
    setDefaultEarningDate();

    if (editingEarningId !== null) {

    editingEarningId = null;

    addEarningsPage.hidden = true;
    earningsHistoryPage.hidden = false;

    showEarningsHistory();

} else {

    earningMessage.textContent = "Zarada je uspješno sačuvana!";
}
});

function showEarnings() {

    const earnings = JSON.parse(
        getPrivateItem("seasonEarnings") || "[]"
    );

    const selectedMonth =
        currentDate.getFullYear() + "-" +
        String(currentDate.getMonth() + 1).padStart(2, "0");

    const totals = {
        tips: 0,
        day: 0,
        night: 0,
        rental: 0,
        other: 0
    };

    for (const earning of earnings) {

        if (earning.date.startsWith(selectedMonth)) {

            totals[earning.category] += Math.round(earning.amount * 100);

        }
    }

    document.getElementById("tips-earnings").textContent = formatMoney(totals.tips);
    document.getElementById("day-earnings").textContent = formatMoney(totals.day);
    document.getElementById("night-earnings").textContent = formatMoney(totals.night);
    document.getElementById("rental-earnings").textContent = formatMoney(totals.rental);
    document.getElementById("other-earnings").textContent = formatMoney(totals.other);

  const salary = calculateSalary(selectedMonth);

document.getElementById("salary-earnings").textContent =
    formatMoney(salary);

const total = salary + totals.tips + totals.day +
              totals.night + totals.rental + totals.other;

    document.getElementById("total-earnings").textContent = formatMoney(total);
}

function formatMoney(amount) {
    return (amount / 100).toFixed(2).replace(".", ",") + " KM";
}


const earningsHistoryBtn = document.getElementById("earnings-history-btn");
const earningsHistoryPage = document.getElementById("earnings-history-page");

earningsHistoryBtn.addEventListener("click", function() {
    earningsPage.hidden = true;
    earningsHistoryPage.hidden = false;

    document.getElementById("history-month").textContent =
        earningsMonth.textContent;
    showEarningsHistory();
});

const historyBackBtn = earningsHistoryPage.querySelector(".back-btn");

historyBackBtn.addEventListener("click", function() {
    earningsHistoryPage.hidden = true;
    earningsPage.hidden = false;

    document.getElementById("history-month").textContent =
        earningsMonth.textContent;

    showEarningsHistory();


});

function showEarningsHistory() {

    const historyList = document.getElementById("history-list");

    const earnings = JSON.parse(
        getPrivateItem("seasonEarnings") || "[]"
    );

    const selectedMonth =
        currentDate.getFullYear() + "-" +
        String(currentDate.getMonth() + 1).padStart(2, "0");

    const monthlyEarnings = earnings.filter(function(earning) {
        return earning.date.startsWith(selectedMonth);
    });
    monthlyEarnings.sort(function(a, b) {
    return b.date.localeCompare(a.date) || b.id - a.id;
});

    const categories = {
        tips: "💸 Bakšiš",
        day: "☀️ Dnevno čuvanje",
        night: "🌙 Noćno čuvanje",
        rental: "❄️ Rental",
        other: "✨ Ostalo"
    };

    historyList.textContent = "";

    if (monthlyEarnings.length === 0) {
        historyList.textContent = "Nema evidentiranih zarada za ovaj mjesec.";
        return;
    }

    for (const earning of monthlyEarnings) {

        const card = document.createElement("div");
        card.className = "history-card";

        const title = document.createElement("h3");
        title.textContent = categories[earning.category];

        const amount = document.createElement("strong");
        amount.textContent = formatMoney(Math.round(earning.amount * 100));

        const date = document.createElement("p");
        date.textContent = earning.date.split("-").reverse().join(".") + ".";

        const note = document.createElement("p");
        note.textContent = earning.note;

        card.append(title, amount, date, note);

const deleteBtn = document.createElement("button");
deleteBtn.type = "button";
deleteBtn.textContent = "🗑️ Obriši";
deleteBtn.className = "delete-earning-btn";

deleteBtn.addEventListener("click", function() {
    deleteEarning(earning.id);
});

const editBtn = document.createElement("button");

editBtn.type = "button";
editBtn.textContent = "✏️ Izmijeni";
editBtn.className = "edit-earning-btn";

editBtn.addEventListener("click", function() {
    editEarning(earning);
});

const actions = document.createElement("div");
actions.className = "history-actions";

actions.append(editBtn, deleteBtn);

card.appendChild(actions);

historyList.appendChild(card);
}
}

async function deleteEarning(id) {

    if (!confirm("Želiš li obrisati ovu zaradu?")) {
        return;
    }

    const earnings = JSON.parse(
        getPrivateItem("seasonEarnings") || "[]"
    );

    const updatedEarnings = earnings.filter(function(earning) {
        return earning.id !== id;
    });

    if (!await savePrivateItem("seasonEarnings", updatedEarnings)) return;

    showEarnings();
    showEarningsHistory();
}


let editingEarningId = null;

function editEarning(earning) {

    editingEarningId = earning.id;

    earningsHistoryPage.hidden = true;
    addEarningsPage.hidden = false;

    earningDate.value = earning.date;
    earningCategory.value = earning.category;
    earningAmount.value = earning.amount;
    earningNote.value = earning.note;

    earningMessage.textContent = "";

    addEarningsPage.querySelector("h1").textContent = "Izmijeni zaradu";
}

// 1. Pristupanje HTML elementima

const calendarMonth = document.getElementById("calendar-month");
const calendarDays = document.getElementById("calendar-days");

const prevCalendarBtn = document.getElementById("prev-calendar-month");
const nextCalendarBtn = document.getElementById("next-calendar-month");

const calendarShiftForm = document.getElementById("calendar-shift-form");
const selectedCalendarDate = document.getElementById("selected-calendar-date");

const shiftType = document.getElementById("shift-type");
const shiftNote = document.getElementById("shift-note");

const cancelShiftBtn = document.getElementById("cancel-shift-btn");
const deleteShiftBtn = document.getElementById("delete-shift-btn");


// 2. Datum i oznake smjena

const calendarDate = new Date();
calendarDate.setDate(1);

let selectedCalendarDay = null;

const shiftSymbols = {
    first: "I",
    second: "II",
    rental: "❄️",
    free: "S",
    combined: "❄️🧒"
};

const shiftNames = {
    first: "Prva smjena",
    second: "Druga smjena",
    rental: "Rental",
    free: "Slobodan dan",
    combined: "Rental + igraonica"
};


// 3. Formatiranje datuma

function getCalendarDateKey(year, month, day) {

    return year + "-" +
        String(month + 1).padStart(2, "0") + "-" +
        String(day).padStart(2, "0");
}


// 4. Učitavanje sačuvanih smjena

function loadCalendarShifts() {

    return JSON.parse(
        getPrivateItem("seasonShifts") || "{}"
    );
}


// 5. Generisanje kalendara

function renderCalendar() {

    const year = calendarDate.getFullYear();
    const month = calendarDate.getMonth();

    calendarMonth.textContent = months[month] + " " + year + ".";

    calendarDays.textContent = "";

    const shifts = loadCalendarShifts();

    const firstDay = new Date(year, month, 1).getDay();

    const emptyDays = (firstDay + 6) % 7;

    const numberOfDays = new Date(year, month + 1, 0).getDate();

    const today = new Date();

    const todayKey = getCalendarDateKey(
        today.getFullYear(),
        today.getMonth(),
        today.getDate()
    );


    // Prazna polja prije prvog dana mjeseca

    for (let i = 0; i < emptyDays; i++) {

        const empty = document.createElement("div");

        calendarDays.appendChild(empty);
    }


    // Kreiranje dana u mjesecu

    for (let day = 1; day <= numberOfDays; day++) {

        const dateKey = getCalendarDateKey(year, month, day);

        const dayBtn = document.createElement("button");

        dayBtn.type = "button";
        dayBtn.className = "calendar-day";

        const dayNumber = document.createElement("span");
        dayNumber.textContent = day;

        dayBtn.appendChild(dayNumber);


        // Prikaz sačuvane smjene

        if (shifts[dateKey]) {

            const shift = shifts[dateKey].shift;

            dayBtn.dataset.shift = shift;

            const symbol = document.createElement("strong");
            symbol.textContent = shiftSymbols[shift];

            dayBtn.appendChild(symbol);

            dayBtn.setAttribute(
                "aria-label",
                dateKey + " – " + shiftNames[shift]
            );

        } else {

            dayBtn.setAttribute("aria-label", dateKey);
        }


        // Označavanje današnjeg datuma

        if (dateKey === todayKey) {
            dayBtn.classList.add("today");
        }


        // Klik na pojedinačni dan

        dayBtn.addEventListener("click", function() {
            openShiftForm(dateKey);
        });

        calendarDays.appendChild(dayBtn);
    }
}


// 6. Otvaranje forme za smjenu

function openShiftForm(dateKey) {

    selectedCalendarDay = dateKey;

    const shifts = loadCalendarShifts();

    const savedShift = shifts[dateKey];

    selectedCalendarDate.textContent =
        dateKey.split("-").reverse().join(".") + ".";

    calendarShiftForm.hidden = false;

    if (savedShift) {

        shiftType.value = savedShift.shift;
        shiftNote.value = savedShift.note;

        deleteShiftBtn.hidden = false;

    } else {

        calendarShiftForm.reset();

        deleteShiftBtn.hidden = true;
    }

    calendarShiftForm.scrollIntoView({
        behavior: "smooth",
        block: "nearest"
    });
}


// 7. Zatvaranje forme

function closeShiftForm() {

    calendarShiftForm.hidden = true;
    calendarShiftForm.reset();

    selectedCalendarDay = null;
}


// 8. Čuvanje smjene

calendarShiftForm.addEventListener("submit", async function(event) {

    event.preventDefault();

    if (selectedCalendarDay === null) {
        return;
    }

    const shifts = loadCalendarShifts();

    shifts[selectedCalendarDay] = {
        shift: shiftType.value,
        note: shiftNote.value.trim()
    };

    if (!await savePrivateItem("seasonShifts", shifts)) return;

    closeShiftForm();
    renderCalendar();
    showEarnings();
});


// 9. Brisanje smjene

deleteShiftBtn.addEventListener("click", async function() {

    if (selectedCalendarDay === null) {
        return;
    }

    if (!confirm("Želiš li obrisati ovu smjenu?")) {
        return;
    }

    const shifts = loadCalendarShifts();

    delete shifts[selectedCalendarDay];

    if (!await savePrivateItem("seasonShifts", shifts)) return;

    closeShiftForm();
    renderCalendar();
    showEarnings();
});


// 10. Odustajanje od unosa

cancelShiftBtn.addEventListener("click", function() {

    closeShiftForm();
});


// 11. Prethodni mjesec

prevCalendarBtn.addEventListener("click", function() {

    calendarDate.setMonth(calendarDate.getMonth() - 1);

    closeShiftForm();
    renderCalendar();
});


// 12. Sljedeći mjesec

nextCalendarBtn.addEventListener("click", function() {

    calendarDate.setMonth(calendarDate.getMonth() + 1);

    closeShiftForm();
    renderCalendar();
});


// 13. Početni prikaz kalendara

renderCalendar();


function getPlannedWorkDays(year, month) {

    const daysInMonth = new Date(year, month + 1, 0).getDate();

    let freeDays = 0;

    for (let day = 1; day <= daysInMonth; day++) {

        const date = new Date(year, month, day);

        if (date.getDay() === 0) {
            freeDays++;
        }
    }

    return daysInMonth - freeDays;
}

function calculateSalary(selectedMonth) {

    const settings = JSON.parse(
        getPrivateItem("seasonSettings") || "{}"
    );

    const salary = Math.round(
        (Number(settings.monthlySalary) || 0) * 100
    );


    // Puna plata za januar i februar

    if (selectedMonth === "2027-01" ||
        selectedMonth === "2027-02") {

        return salary;
    }


    // Planirani radni dani za nepotpune mjesece

  if (selectedMonth !== "2026-12" &&
    selectedMonth !== "2027-03") {
    return 0;
}

const parts = selectedMonth.split("-");

const year = Number(parts[0]);
const month = Number(parts[1]) - 1;

const plannedDays = getPlannedWorkDays(year, month);


    // Učitavanje smjena

    const shifts = loadCalendarShifts();

    const today = new Date();

    const todayKey = getCalendarDateKey(
        today.getFullYear(),
        today.getMonth(),
        today.getDate()
    );

    const workingShifts = [
        "first",
        "second",
        "rental",
        "combined"
    ];

    let workedDays = 0;


    // Brojanje radnih dana

    for (const date in shifts) {

        if (date.startsWith(selectedMonth) &&
            date <= todayKey &&
            workingShifts.includes(shifts[date].shift)) {

            workedDays++;
        }
    }


    // Obračun plate

   return Math.round(
    salary / plannedDays * workedDays
);
}

// 1. Pristupanje elementima statistike

const statNavBtn = document.getElementById("statistics-btn");
const statPage = document.getElementById("statistics-page");
const statisticsPeriod = document.getElementById("statistics-period");

const statBackBtn = statPage.querySelector(".back-btn");


// 2. Mjeseci koji pripadaju sezoni

const seasonMonths = [
    { key: "2026-12", name: "Decembar" },
    { key: "2027-01", name: "Januar" },
    { key: "2027-02", name: "Februar" },
    { key: "2027-03", name: "Mart" }
];


// 3. Prikaz statistike

function showStatistics() {

    const period = statisticsPeriod.value;

    const earnings = JSON.parse(
        getPrivateItem("seasonEarnings") || "[]"
    );

    const shifts = loadCalendarShifts();

    const selectedMonths = period === "all"
        ? seasonMonths.map(function(month) {
            return month.key;
        })
        : [period];


    // Računanje ukupne plate

    let salary = 0;

    for (const month of selectedMonths) {
        salary += calculateSalary(month);
    }


    // Zarada po kategorijama

    const totals = {
        tips: 0,
        day: 0,
        night: 0,
        rental: 0,
        other: 0
    };

    for (const earning of earnings) {

        const month = earning.date.slice(0, 7);

        if (selectedMonths.includes(month)) {

            totals[earning.category] +=
                Math.round(earning.amount * 100);
        }
    }


    // Ukupna zarada

    const total = salary + totals.tips + totals.day +
                  totals.night + totals.rental + totals.other;

    document.getElementById("stat-total").textContent =
        formatMoney(total);

    document.getElementById("stat-salary").textContent =
        formatMoney(salary);

    document.getElementById("stat-tips").textContent =
        formatMoney(totals.tips);

    document.getElementById("stat-day").textContent =
        formatMoney(totals.day);

    document.getElementById("stat-night").textContent =
        formatMoney(totals.night);

    document.getElementById("stat-rental").textContent =
        formatMoney(totals.rental);

    document.getElementById("stat-other").textContent =
        formatMoney(totals.other);


    // Brojanje smjena

    const shiftCounts = {
        first: 0,
        second: 0,
        rental: 0,
        combined: 0,
        free: 0
    };

    const today = new Date();

    const todayKey = getCalendarDateKey(
        today.getFullYear(),
        today.getMonth(),
        today.getDate()
    );

    for (const date in shifts) {

        const month = date.slice(0, 7);

        if (selectedMonths.includes(month) &&
            date <= todayKey) {

            const shift = shifts[date].shift;

            shiftCounts[shift]++;
        }
    }

    const workDays = shiftCounts.first +
                     shiftCounts.second +
                     shiftCounts.rental +
                     shiftCounts.combined;

    document.getElementById("stat-work-days").textContent =
        workDays;

    document.getElementById("stat-free-days").textContent =
        shiftCounts.free;

    document.getElementById("stat-first-shifts").textContent =
        shiftCounts.first;

    document.getElementById("stat-second-shifts").textContent =
        shiftCounts.second;

    document.getElementById("stat-rental-shifts").textContent =
        shiftCounts.rental;

    document.getElementById("stat-combined-shifts").textContent =
        shiftCounts.combined;


    // Grafik zarade po mjesecima

    document.getElementById("stat-monthly-card").hidden =
        period !== "all";

    if (period === "all") {
        showMonthlyChart(earnings);
    }
}


// 4. Generisanje grafikona

function showMonthlyChart(earnings) {

    const monthlyList = document.getElementById("stat-monthly-list");

    monthlyList.textContent = "";

    const monthlyTotals = [];

    for (const month of seasonMonths) {

        let total = calculateSalary(month.key);

        for (const earning of earnings) {

            if (earning.date.startsWith(month.key)) {

                total += Math.round(earning.amount * 100);
            }
        }

        monthlyTotals.push({
            name: month.name,
            total: total
        });
    }

    const maxTotal = Math.max(
        1,
        ...monthlyTotals.map(function(month) {
            return month.total;
        })
    );


    // Kreiranje pojedinačnih traka

    for (const month of monthlyTotals) {

        const row = document.createElement("div");
        row.className = "stat-month-row";

        const info = document.createElement("div");
        info.className = "stat-month-info";

        const name = document.createElement("span");
        name.textContent = month.name;

        const amount = document.createElement("strong");
        amount.textContent = formatMoney(month.total);

        info.append(name, amount);

        const bar = document.createElement("div");
        bar.className = "stat-bar";

        const fill = document.createElement("div");
        fill.className = "stat-bar-fill";

        fill.style.width = (month.total / maxTotal * 100) + "%";

        bar.appendChild(fill);

        row.append(info, bar);

        monthlyList.appendChild(row);
    }
}


// 5. Otvaranje statistike

statNavBtn.addEventListener("click", function() {

    homePage.hidden = true;
    statPage.hidden = false;

    showStatistics();
});


// 6. Povratak na početnu

statBackBtn.addEventListener("click", function() {

    statPage.hidden = true;
    homePage.hidden = false;
});


// 7. Promjena perioda

statisticsPeriod.addEventListener("change", function() {

    showStatistics();
});

const exportBackupBtn = document.getElementById("export-backup-btn");
const importBackupBtn = document.getElementById("import-backup-btn");
const backupFile = document.getElementById("backup-file");
const backupMessage = document.getElementById("backup-message");


// Izvoz: samo šifrovana evidencija, bez korisničkog imena ili provjere lozinke.
exportBackupBtn.addEventListener("click", function() {
    if (!privateData || !activeAccount || vaultBusy) {
        backupMessage.textContent = "Prijavi se ili sačekaj da se čuvanje završi.";
        return;
    }
    const backup = { version: 2, vault: activeAccount.vault };
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "dnevnik-sezone-sifrovana-kopija.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    backupMessage.textContent = "Šifrovana kopija je pripremljena. Za uvoz koristi lozinku kojom je napravljena.";
});

// Otvaranje prozora za izbor fajla

importBackupBtn.addEventListener("click", function() {

    backupFile.click();
});


// Provjera sadržaja sigurnosne kopije

function isBackupObject(value) {

    return value !== null &&
           typeof value === "object" &&
           !Array.isArray(value);
}

function isCalendarDate(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const date = new Date(value + "T00:00:00Z");
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function isValidBackup(backup) {

    if (!isBackupObject(backup) ||
        backup.version !== 1 ||
        !isBackupObject(backup.settings) ||
        !Array.isArray(backup.earnings) ||
        !isBackupObject(backup.shifts)) {

        return false;
    }

    const categories = ["tips", "day", "night", "rental", "other"];

    const validEarnings = backup.earnings.every(function(earning) {

        return isBackupObject(earning) &&
               Number.isSafeInteger(earning.id) &&
               isCalendarDate(earning.date) &&
               categories.includes(earning.category) &&
               Number.isFinite(earning.amount) &&
               earning.amount >= 0 &&
               typeof earning.note === "string";
    });

    const shiftTypes = [
        "first", "second", "rental", "combined", "free"
    ];

    const validShifts = Object.entries(backup.shifts).every(
        function([date, shift]) {

            return isCalendarDate(date) &&
                   isBackupObject(shift) &&
                   shiftTypes.includes(shift.shift) &&
                   typeof shift.note === "string";
        }
    );

    const validSettings = Object.values(backup.settings).every(
        function(value) {
            return value === null ||
                   (Number.isFinite(value) && value >= 0);
        }
    );

    const uniqueIds = new Set(
        backup.earnings.map(function(earning) {
            return earning?.id;
        })
    );

    return validEarnings &&
           validShifts &&
           validSettings &&
           uniqueIds.size === backup.earnings.length;
}


// Uvoz iz druge instalacije: otključaj kopiju njenom lozinkom,
// a zatim sačuvaj pod trenutnom lozinkom ovog uređaja.
backupFile.addEventListener("change", async function() {
    const file = backupFile.files[0];
    if (!file) return;
    try {
        if (!privateData || !vaultKey || vaultBusy) throw new Error("Prvo se prijavi i sačekaj čuvanje.");
        if (file.size > 14000000) throw new Error("Datoteka je prevelika.");
        const backup = JSON.parse(await file.text());
        let importedData;

        if (isBackupObject(backup) && backup.version === 2 && validEnvelope(backup.vault)) {
            const secret = await requestVaultPassword(
                "Otključaj sigurnosnu kopiju",
                "Unesi lozinku kojom je kopija napravljena. Može se razlikovati od lozinke ovog uređaja."
            );
            if (secret === null) return;
            const sourceKey = await deriveVaultKey(secret, new Uint8Array(backup.vault.salt));
            importedData = await decryptVault(backup.vault, sourceKey);
        } else if (isValidBackup(backup)) {
            // Podržavamo i ranije napravljene, nešifrovane kopije.
            importedData = backup;
        } else {
            throw new Error("Neispravan ili nepodržan fajl.");
        }

        if (!confirm("Uvoz zamjenjuje trenutne podatke. Napravi kopiju prije uvoza. Nastaviti?")) return;
        if (!await savePrivateData(importedData, backupMessage)) return;

        loadSettings();
        showEarnings();
        showEarningsHistory();
        closeShiftForm();
        renderCalendar();
        backupMessage.textContent = "Podaci su uspješno uvezeni i šifrovani lozinkom ovog uređaja.";
    } catch (error) {
        console.error(error);
        backupMessage.textContent = "Uvoz nije uspio. Provjeri fajl i njegovu lozinku.";
    } finally {
        backupFile.value = "";
    }
});
if ("serviceWorker" in navigator) {

    window.addEventListener("load", function() {

        navigator.serviceWorker.register("./service-worker.js")
            .catch(function(error) {
                console.error(error);
            });
    });
}