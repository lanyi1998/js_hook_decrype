(function () {
    const BRIDGE_URL = "http://127.0.0.1:9999";

    /**
     * Site-specific Encryption Logic
     */
    function Encryption(plainText) {
        return window.raw_encrypt(plainText);
    }

    /**
     * Site-specific Decryption Logic
     * Replace 'window.targetDecrypt' with the actual function found on the site
     */
    function Decryption(cipherText) {
       return window.raw_decrypt(cipherText);
    }

    /**
     * Send result back to Burp Bridge
     */
    async function reportResult(taskId, result) {
        try {
            await fetch(`${BRIDGE_URL}/task`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    id: taskId,
                    result: result
                })
            });
        } catch (e) {
            console.error("Failed to report result:", e);
        }
    }

    async function pollTask() {
        try {
            const resp = await fetch(`${BRIDGE_URL}/task`);
            const task = await resp.json();

            // Ignore IDLE state to reduce console noise
            if (task.type === "IDLE") {
                return;
            }

            console.log("New Task Received:", task.type, task.id);

            let result = null;
            if (task.type === "ENCRYPT") {
                result = await Encryption(task.payload);
            } else if (task.type === "DECRYPT") {
                console.log( "DECRYPT",task.payload)
                result = await Decryption(task.payload);
            }

            if (result !== null) {
                await reportResult(task.id, result);
                console.log("Task Completed:", task.id);
            }

        } catch (e) {
            // console.error("Poll Error:", e.message);
        } finally {
            // Use 200ms-500ms for better responsiveness
            setTimeout(pollTask, 300);
        }
    }

    console.log("JS Bridge Client Started... Waiting for tasks.");
    pollTask();
})();