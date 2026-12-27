(function () {
    const maxChars = 10000;
    const payloadVersion = 1;
    const kdfIterations = 310000;
    const minimumExtraPasswordLength = 12;
    const algorithmName = "AES-256-GCM";
    const kdfName = "PBKDF2-SHA256";

    function hasWebCrypto() {
        return Boolean(
            window.crypto &&
            window.crypto.subtle &&
            window.crypto.getRandomValues &&
            window.TextEncoder &&
            window.TextDecoder);
    }

    function bytesToBase64(bytes) {
        let binary = "";
        const chunkSize = 0x8000;

        for (let index = 0; index < bytes.length; index += chunkSize) {
            const chunk = bytes.subarray(index, index + chunkSize);
            binary += String.fromCharCode.apply(null, chunk);
        }

        return window.btoa(binary);
    }

    function base64ToBytes(value) {
        const binary = window.atob(value);
        const bytes = new Uint8Array(binary.length);

        for (let index = 0; index < binary.length; index += 1) {
            bytes[index] = binary.charCodeAt(index);
        }

        return bytes;
    }

    function encodeText(value) {
        return new TextEncoder().encode(value);
    }

    function decodeText(value) {
        return new TextDecoder().decode(value);
    }

    async function deriveAesKey(extraPassword, salt, usages) {
        const baseKey = await window.crypto.subtle.importKey(
            "raw",
            encodeText(extraPassword),
            "PBKDF2",
            false,
            ["deriveKey"]);

        return window.crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: kdfIterations,
                hash: "SHA-256"
            },
            baseKey,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            usages);
    }

    async function encryptSecret(secret, extraPassword) {
        const salt = new Uint8Array(16);
        const nonce = new Uint8Array(12);
        window.crypto.getRandomValues(salt);
        window.crypto.getRandomValues(nonce);

        const key = await deriveAesKey(extraPassword, salt, ["encrypt"]);
        const ciphertext = await window.crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: nonce
            },
            key,
            encodeText(secret));

        return JSON.stringify({
            version: payloadVersion,
            algorithm: algorithmName,
            kdf: kdfName,
            iterations: kdfIterations,
            salt: bytesToBase64(salt),
            nonce: bytesToBase64(nonce),
            ciphertext: bytesToBase64(new Uint8Array(ciphertext))
        });
    }

    async function decryptSecret(payloadJson, extraPassword) {
        const payload = JSON.parse(payloadJson);
        if (
            payload.version !== payloadVersion ||
            payload.algorithm !== algorithmName ||
            payload.kdf !== kdfName ||
            payload.iterations !== kdfIterations) {
            throw new Error("Unsupported encrypted payload.");
        }

        const salt = base64ToBytes(payload.salt);
        const nonce = base64ToBytes(payload.nonce);
        const ciphertext = base64ToBytes(payload.ciphertext);
        const key = await deriveAesKey(extraPassword, salt, ["decrypt"]);
        const plaintext = await window.crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: nonce
            },
            key,
            ciphertext);

        return decodeText(plaintext);
    }

    function setStatus(status, text, state) {
        if (!status) {
            return;
        }

        const textTarget = status.querySelector("[data-encryption-status-text], [data-decryption-status-text], [data-response-decryption-status-text]");
        const spinner = status.querySelector(".encryption-status__spinner");

        if (textTarget) {
            textTarget.textContent = text;
        }

        if (spinner) {
            spinner.hidden = state !== "working";
        }

        status.classList.remove("d-none", "is-error", "is-success", "is-working");
        status.classList.add(`is-${state}`);
    }

    function clearStatus(status) {
        if (status) {
            status.classList.add("d-none");
            status.classList.remove("is-error", "is-success", "is-working");
        }
    }

    function nextFrame() {
        return new Promise((resolve) => window.requestAnimationFrame(resolve));
    }

    function wireCounter(inputId, counterId, warningId) {
        const input = document.getElementById(inputId);
        const counter = document.getElementById(counterId);
        const warning = document.getElementById(warningId);

        if (!input || !counter || !warning) {
            return;
        }

        function updateCount() {
            const length = input.value.length;
            const remaining = Math.max(0, maxChars - length);
            counter.textContent = `${length} / ${maxChars} characters (${remaining} left)`;

            if (length > maxChars) {
                warning.classList.remove("d-none");
                counter.classList.add("text-danger");
            } else {
                warning.classList.add("d-none");
                counter.classList.remove("text-danger");
            }
        }

        input.addEventListener("input", updateCount);
        updateCount();
    }

    async function setupShareAccess() {
        const form = document.querySelector("form[data-share-access]");
        if (!form || form.dataset.viewerReady !== "true") {
            return;
        }

        const ready = form.querySelector('[name="BrowserReady"]');
        const status = form.querySelector("[data-browser-status]");
        const submit = form.querySelector('button[type="submit"]');
        if (!ready || !status || !submit) {
            return;
        }

        // Exercise the same code as the viewer before spending a one-time link.
        try {
            if (!hasWebCrypto()) {
                throw new Error();
            }

            const sample = bytesToBase64(window.crypto.getRandomValues(new Uint8Array(16)));
            const encrypted = await encryptSecret(sample, sample);
            if (await decryptSecret(encrypted, sample) !== sample) {
                throw new Error();
            }
        } catch {
            status.textContent = "This browser cannot open the share safely. Try a current browser over HTTPS. This check leaves the link available.";
            return;
        }

        ready.value = "true";
        ready.disabled = false;
        status.hidden = true;
        submit.disabled = false;
    }

    function setupUnlock(panel, payload, onUnlock) {
        const password = panel.querySelector('input[type="password"]');
        const button = panel.querySelector('button[type="button"]');
        const status = panel.querySelector(".encryption-status");
        if (!payload || !password || !button || !hasWebCrypto()) {
            setStatus(status, "This browser cannot decrypt the content. Use a current browser over HTTPS.", "error");
            return;
        }

        async function unlock() {
            if (button.disabled || !panel.isConnected) {
                return;
            }

            const suppliedPassword = password.value;
            if (!suppliedPassword) {
                setStatus(status, "Enter the extra password.", "error");
                password.focus();
                return;
            }

            button.disabled = true;
            password.readOnly = true;
            setStatus(status, "Decrypting...", "working");
            try {
                const plaintext = await decryptSecret(payload.value, suppliedPassword);
                if (onUnlock(plaintext, suppliedPassword)) {
                    password.value = "";
                    panel.remove();
                    return;
                }

                clearStatus(status);
            } catch {
                setStatus(status, "Unable to decrypt. Check the extra password.", "error");
            }

            button.disabled = false;
            password.readOnly = false;
            password.focus();
        }

        button.addEventListener("click", unlock);
        password.addEventListener("keydown", function (event) {
            if (event.key === "Enter") {
                event.preventDefault();
                unlock();
            }
        });
    }

    function setupCredentialDecryption() {
        const panel = document.querySelector("[data-client-decryption]");
        if (!panel) {
            return;
        }

        const source = document.getElementById("credentialSecretEncryptedPayload");
        const secret = document.getElementById("credentialSecretRaw");
        const container = document.getElementById("credentialSecret");
        const output = container?.querySelector("[data-secret-output]");
        const show = document.querySelector('[data-secret-toggle="credentialSecret"]');
        const copy = document.querySelector('[data-copy-target="credentialSecretRaw"]');
        if (!secret || !container || !output || !show || !copy) {
            return;
        }

        setupUnlock(panel, source, function (plaintext) {
            const mask = "*".repeat(Math.max(12, Math.min(plaintext.length, 32)));
            secret.value = plaintext;
            container.dataset.secretPlaceholder = mask;
            output.textContent = mask;
            show.disabled = false;
            copy.disabled = false;
            show.focus();
            return true;
        });
    }

    function isFormValid(form) {
        if (!form.reportValidity()) {
            return false;
        }

        return typeof window.jQuery?.fn?.valid !== "function" || window.jQuery(form).valid();
    }

    function submitPayload(form, fieldName, value) {
        // The unnamed editor is never a successful form control, even on native submission.
        const payload = document.createElement("input");
        payload.type = "hidden";
        payload.name = fieldName;
        payload.value = value;
        form.append(payload);
        try {
            HTMLFormElement.prototype.submit.call(form);
        } finally {
            payload.remove();
        }
    }

    function setupEditor() {
        const form = document.querySelector("form[data-client-encryption-create], form[data-client-encryption-response]");
        if (!form) {
            return;
        }

        const isResponse = form.hasAttribute("data-client-encryption-response");
        const editor = document.getElementById(isResponse ? "PartnerResponse" : "secretText");
        const protection = document.getElementById("UseClientEncryption");
        const submit = form.querySelector('button[type="submit"]');
        const panel = document.getElementById("clientEncryptionPanel");
        const password = document.getElementById("extraPassword");
        const confirmation = document.getElementById("confirmExtraPassword");
        const status = document.getElementById("clientEncryptionStatus");
        const unlockPanel = document.querySelector("[data-client-response-decryption]");
        const clearButton = document.getElementById("clearSecretButton");
        if (!editor || !protection || !submit || !status) {
            return;
        }

        let unlockedPassword = "";
        let submitting = false;

        function isProtected() {
            return protection.type === "checkbox" ? protection.checked : protection.value === "true";
        }

        function updateControls() {
            const enabled = isProtected();
            panel?.classList.toggle("d-none", !enabled);
            for (const input of [password, confirmation]) {
                if (input) {
                    input.required = enabled;
                    input.disabled = !enabled;
                    if (!enabled) {
                        input.value = "";
                    }
                }
            }

            if (clearButton) {
                clearButton.disabled = editor.disabled || submitting;
            }

            const unsupported = enabled && !hasWebCrypto();
            submit.disabled = submitting || editor.disabled || unsupported;
            if (unsupported) {
                setStatus(status, "Browser encryption is unavailable. Use a current browser over HTTPS.", "error");
            } else if (!submitting) {
                clearStatus(status);
            }
        }

        if (unlockPanel) {
            setupUnlock(unlockPanel, document.getElementById("existingResponseEncryptedPayload"), function (plaintext, suppliedPassword) {
                if (editor.value && !window.confirm("Replace your unsaved changes with the decrypted content?")) {
                    return false;
                }

                unlockedPassword = suppliedPassword;
                editor.value = plaintext;
                editor.disabled = false;
                editor.dispatchEvent(new Event("input", { bubbles: true }));
                updateControls();
                editor.focus();
                return true;
            });
        }

        clearButton?.addEventListener("click", function () {
            editor.value = "";
            editor.dispatchEvent(new Event("input", { bubbles: true }));
            editor.focus();
        });

        form.addEventListener("submit", async function (event) {
            event.preventDefault();
            if (submitting || submit.disabled || editor.disabled || !isFormValid(form)) {
                return;
            }

            const draft = editor.value;
            const protectedMode = isProtected();
            const extraPassword = unlockedPassword || password?.value;
            if (!draft.trim() || draft.length > maxChars) {
                setStatus(status, "Enter between 1 and 10000 characters.", "error");
                editor.focus();
                return;
            }

            if (protectedMode && !unlockedPassword) {
                if (!extraPassword || extraPassword.length < minimumExtraPasswordLength) {
                    setStatus(status, `Extra password must be at least ${minimumExtraPasswordLength} characters.`, "error");
                    password?.focus();
                    return;
                }

                if (extraPassword !== confirmation?.value) {
                    setStatus(status, "Extra password confirmation does not match.", "error");
                    confirmation?.focus();
                    return;
                }
            }

            submitting = true;
            updateControls();
            try {
                if (protectedMode) {
                    setStatus(status, "Encrypting...", "working");
                    await nextFrame();
                    const encrypted = await encryptSecret(draft, extraPassword);
                    if (!isProtected() || editor.value !== draft ||
                        (!unlockedPassword && (password.value !== extraPassword || confirmation.value !== extraPassword)) ||
                        !isFormValid(form)) {
                        throw new Error();
                    }

                    submitPayload(form, isResponse ? "ClientEncryptedPartnerResponsePayload" : "ClientEncryptedPasswordPayload", encrypted);
                } else {
                    submitPayload(form, isResponse ? "PartnerResponse" : "Password", draft);
                }
            } catch {
                submitting = false;
                updateControls();
                setStatus(status, "Nothing was submitted. Check the form and try again.", "error");
            }
        });

        protection.addEventListener("change", updateControls);
        form.querySelector("[data-browser-status]").hidden = true;
        updateControls();
    }

    wireCounter("secretText", "secretTextCounter", "secretTextWarning");
    wireCounter("instructionsText", "instructionsTextCounter", "instructionsTextWarning");
    wireCounter("PartnerResponse", "partnerResponseCounter", "partnerResponseWarning");
    setupShareAccess();
    setupEditor();
    setupCredentialDecryption();
})();
