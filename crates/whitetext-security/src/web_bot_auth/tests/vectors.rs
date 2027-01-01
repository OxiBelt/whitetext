//! The test vectors of Appendix E.

/// The fields of a signed message.
pub(super) struct Vector {
    pub(super) agent: &'static str,
    pub(super) input: &'static str,
    pub(super) signature: &'static str,
}

/// E.1.1.
pub(super) const RSA_PSS: Vector = Vector {
    agent: "sig2=\"https://signature-agent.test\"",
    input: concat!(
        "sig2=(\"@authority\" \"signature-agent\";key=\"sig2\");created=173",
        "5689600;keyid=\"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA\";",
        "alg=\"rsa-pss-sha512\";expires=4889289600;nonce=\"wcfPQPh7Szkvr",
        "IVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PP",
        "CD+J58YofY1zg==\";tag=\"web-bot-auth\"",
    ),
    signature: concat!(
        "sig2=:iOCCPgZeV5D5KlfZLXIFQOZR2njqFiCMZIrb5HRRLrFZR5Wtpsn7Hw",
        "bKfWYHqW3dYU7HV/RohjNg7fuyQ1Mdy2J4mya9JnQCZtCcIcOK/LM9Yc6g6Z",
        "Tw0onurllrzEzuNQIFFkBTgPJZlA3rHioFrmDmn+nnN7HaC+it/PA2iGfENH",
        "Yq9D3Ud7ZeDICmF1s5bsMgc+y+MxTPFQHxOEyhbCDjZbT5yeSkGP1Czczg7C",
        "pf0Fz/wuF3mJJ7TL1mzQk3PPizXFr/EnjdUWri1/W8M/f93d389BFF+qbkIS",
        "zAvOHEk5TqOoyrzzotTn3xmYN6SCGTHG42fK4rA4Ei0qCnnA==:",
    ),
};

/// E.1.2.
pub(super) const RSA_PSS_LEGACY: Vector = Vector {
    agent: "\"https://signature-agent.test\"",
    input: concat!(
        "sig2=(\"@authority\" \"signature-agent\");created=1735689600;key",
        "id=\"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA\";alg=\"rsa-ps",
        "s-sha512\";expires=1735693200;nonce=\"XSHtZVCThSIAksXsH9WBs6At",
        "xtXC0eQGiIcUGSoJstFs8lAWakjhrfwzLhyjtme5iXMZvmFWqDEs6cT3Jf+B",
        "bQ==\";tag=\"web-bot-auth\"",
    ),
    signature: concat!(
        "sig2=:I1QWNzGXdP1a4dSvOHLCVOOanEYHDk+ZsVxM9MLX/p4ko69ghKwR5E",
        "OtAD96g7g4GWP7lmpM/jFAf9q8EFRDTPLjUXySwMv4YPgabv2LQihTJG2y8a",
        "2m6IGltyruwQNiqSJVUuRaG9+b17CGmAMFZh30X6GXLdQJrCARpeTqPwp2DC",
        "+a8haDE/VE5EruqzjA5/2mKwvrkzkSqeW5tOVtFwWRRHIOidquf/8Je6kM9m",
        "hgkg4arudLA5SL4wyyYE1jURIgcOl8agrfdJ5Def23DIRtiOLRa8jT9cpTLF",
        "AuFHN+mrZA/LH9h0gSIg1cPb+0cMASee5uku1KjWcFer7jWA==:",
    ),
};

/// E.2.1.
pub(super) const ED25519: Vector = Vector {
    agent: "sig2=\"https://signature-agent.test\"",
    input: concat!(
        "sig2=(\"@authority\" \"signature-agent\";key=\"sig2\");created=173",
        "5689600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";",
        "alg=\"ed25519\";expires=4889289600;nonce=\"n9p433xm+NJ3ph3upfBI",
        "GmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1",
        "YsauiA==\";tag=\"web-bot-auth\"",
    ),
    signature: concat!(
        "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu",
        "5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:",
    ),
};

/// E.2.2.
pub(super) const ED25519_LEGACY: Vector = Vector {
    agent: "\"https://signature-agent.test\"",
    input: concat!(
        "sig2=(\"@authority\" \"signature-agent\");created=1735689600;key",
        "id=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed2551",
        "9\";expires=1735693200;nonce=\"e8N7S2MFd/qrd6T2R3tdfAuuANngKI7",
        "LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==\";t",
        "ag=\"web-bot-auth\"",
    ),
    signature: concat!(
        "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+",
        "mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:",
    ),
};

/// E.2.3.
pub(super) const DIRECTORY: Vector = Vector {
    agent: "",
    input: concat!(
        "binding=(\"@authority\";req \"content-digest\");created=17356896",
        "00;expires=4889289600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5S",
        "olqXBCW38r0U\";tag=\"http-message-signatures-directory\"",
    ),
    signature: concat!(
        "binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt",
        "0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:",
    ),
};

/// The body of E.2.3.
pub(super) const DIRECTORY_BODY: &str = concat!(
    "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",",
    "\"kid\":\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\",",
    "\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\",",
    "\"use\":\"sig\"}]}",
);

/// The `Content-Digest` of E.2.3.
pub(super) const DIRECTORY_DIGEST: &str = "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:";
