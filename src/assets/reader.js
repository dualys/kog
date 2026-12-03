const DEPTH_NAMES = {
    1: "1/9 (Étincelle)",
    2: "2/9 (Mot)",
    3: "3/9 (Atome 30s)",
    4: "4/9 (Exemple 2m)",
    5: "5/9 (Cours 5m)",
    6: "6/9 (Étude 15m)",
    7: "7/9 (Ombre Yin)",
    8: "8/9 (Traité 30m)",
    9: "9/9 (Laboratoire)"
};

let sap = Number(localStorage.getItem('kog_sap') || 0);
const sapMeter = document.getElementById('sapMeter');
if (sapMeter) sapMeter.innerHTML = '&#9728; Sève : ' + sap;

function setMode(mode) {
    document.documentElement.setAttribute('data-polarity', mode);
    document.querySelectorAll('.cassette-btn').forEach(b => {
        b.classList.toggle('active', b.dataset.mode === mode);
    });
    document.querySelectorAll('.chapter').forEach(ch => {
        ch.querySelectorAll('.track').forEach(t => t.classList.remove('active'));
        const target = ch.querySelector('.track-' + mode);
        if (target) target.classList.add('active');
    });
}

function setDepth(val) {
    const d = Number(val);
    const label = document.getElementById('depthLabel');
    if (label) label.textContent = DEPTH_NAMES[d] || (d + '/9');
    document.querySelectorAll('.depth-block').forEach(el => {
        const minD = Number(el.dataset.minDepth || 1);
        el.style.display = d >= minD ? '' : 'none';
    });
    document.querySelectorAll('.depth-only-low').forEach(el => {
        el.style.display = d < 3 ? '' : 'none';
    });
}

document.querySelectorAll('.kof-input').forEach(ta => {
    ta.addEventListener('input', () => {
        const len = ta.value.trim().length;
        const counter = ta.parentElement.querySelector('.char-count');
        counter.textContent = len + ' / 72 caractères' + (len >= 72 ? ' ✓' : '');
    });
});

function harvestLight(btn, slug) {
    const ta = btn.closest('.box-socratic').querySelector('.kof-input');
    const len = ta.value.trim().length;
    if (len < 72) {
        alert('Règle maïeutique des 72 caractères : développe encore un peu ta pensée (' + len + '/72).');
        return;
    }
    sap += 128;
    localStorage.setItem('kog_sap', sap);
    localStorage.setItem('kog_kof_' + slug, ta.value.trim());
    if (sapMeter) sapMeter.innerHTML = '&#9728; Sève : ' + sap;
    btn.textContent = '✓ Lumière absorbée (+128)';
}

setDepth(9);
