/* Secure Online Examination System - Common Client Scripts */

document.addEventListener("DOMContentLoaded", () => {
  // Auto-dismiss non-error flash messages smoothly after 5 seconds
  document.querySelectorAll(".alert.auto-dismiss").forEach((alertEl) => {
    setTimeout(() => {
      if (window.bootstrap && bootstrap.Alert) {
        bootstrap.Alert.getOrCreateInstance(alertEl).close();
      } else {
        alertEl.remove();
      }
    }, 5000);
  });

  // Toggle password visibility on login/register forms
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      const icon = btn.querySelector("i");
      if (icon) {
        icon.className = isPassword ? "bi bi-eye-slash" : "bi bi-eye";
      }
    });
  });

  // Initialize Exam Taking Engine if present on the page
  const examApp = document.getElementById("exam-app");
  if (examApp) {
    initExamEngine(examApp);
  }
});

function initExamEngine(root) {
  const attemptId = Number(root.dataset.attemptId);
  const csrfToken = root.dataset.csrfToken;
  const saveUrl = root.dataset.saveUrl;
  const reviewUrl = root.dataset.reviewUrl;
  const submitForm = document.getElementById("submitExamForm");
  const autoSubmitInput = document.getElementById("autoSubmitFlag");

  // Server-authoritative remaining time (no restart on page reload)
  let remainingSeconds = Math.max(0, Number(root.dataset.remainingSeconds || 0));
  const initialClientMark = Date.now();
  const serverDeadlineMs = initialClientMark + remainingSeconds * 1000;

  const panels = Array.from(document.querySelectorAll(".question-panel"));
  const navButtons = Array.from(document.querySelectorAll(".q-nav-btn"));
  const prevBtn = document.getElementById("prevBtn");
  const nextBtn = document.getElementById("nextBtn");
  const reviewBtn = document.getElementById("reviewBtn");
  const clearBtn = document.getElementById("clearBtn");
  const saveStatus = document.getElementById("saveStatus");
  const timerEl = document.getElementById("examTimer");
  const timerPill = document.getElementById("timerPill");

  const answeredCountEl = document.getElementById("answeredCount");
  const unansweredCountEl = document.getElementById("unansweredCount");
  const reviewCountEl = document.getElementById("reviewCount");

  const modalAttemptedEl = document.getElementById("modalAttempted");
  const modalUnansweredEl = document.getElementById("modalUnanswered");
  const modalReviewEl = document.getElementById("modalReview");

  const totalQuestions = panels.length;
  let currentIndex = 0;
  let isSubmitting = false;

  // Build state from server-rendered DOM attributes
  const answers = {};
  const reviewed = new Set();

  panels.forEach((panel) => {
    const qid = Number(panel.dataset.questionId);
    const saved = panel.dataset.savedAnswer || "";
    if (saved) answers[qid] = saved;
    if (panel.dataset.markedReview === "1") reviewed.add(qid);
  });

  function setSaveStatus(text, type = "muted") {
    if (!saveStatus) return;
    saveStatus.textContent = text;
    saveStatus.className = `small fw-semibold text-${type}`;
  }

  function updateCountersAndPalette() {
    let answeredCount = 0;
    panels.forEach((panel, idx) => {
      const qid = Number(panel.dataset.questionId);
      const isAnswered = Boolean(answers[qid]);
      const isReview = reviewed.has(qid);
      if (isAnswered) answeredCount += 1;

      const btn = navButtons[idx];
      if (!btn) return;
      btn.classList.toggle("answered", isAnswered);
      btn.classList.toggle("review", isReview);
      btn.classList.toggle("current", idx === currentIndex);
    });

    const unansweredCount = totalQuestions - answeredCount;
    const reviewCount = reviewed.size;

    if (answeredCountEl) answeredCountEl.textContent = answeredCount;
    if (unansweredCountEl) unansweredCountEl.textContent = unansweredCount;
    if (reviewCountEl) reviewCountEl.textContent = reviewCount;

    if (modalAttemptedEl) modalAttemptedEl.textContent = answeredCount;
    if (modalUnansweredEl) modalUnansweredEl.textContent = unansweredCount;
    if (modalReviewEl) modalReviewEl.textContent = reviewCount;
  }

  function showQuestion(index) {
    if (index < 0 || index >= totalQuestions) return;
    currentIndex = index;

    panels.forEach((panel, idx) => {
      panel.classList.toggle("d-none", idx !== currentIndex);
    });

    const currentPanel = panels[currentIndex];
    const qid = Number(currentPanel.dataset.questionId);

    if (prevBtn) prevBtn.disabled = currentIndex === 0;
    if (nextBtn) {
      nextBtn.disabled = currentIndex === totalQuestions - 1;
    }

    if (reviewBtn) {
      const isMarked = reviewed.has(qid);
      reviewBtn.classList.toggle("btn-warning", isMarked);
      reviewBtn.classList.toggle("btn-outline-warning", !isMarked);
      reviewBtn.innerHTML = isMarked
        ? '<i class="bi bi-flag-fill me-1"></i> Marked for Review'
        : '<i class="bi bi-flag me-1"></i> Mark for Review';
    }

    updateCountersAndPalette();
  }

  function syncServerTimer(serverRemaining) {
    if (typeof serverRemaining === "number" && !Number.isNaN(serverRemaining)) {
      remainingSeconds = Math.max(0, serverRemaining);
    }
  }

  function handleExpiryRedirect(redirectUrl) {
    if (isSubmitting) return;
    isSubmitting = true;
    if (autoSubmitInput) autoSubmitInput.value = "1";
    if (redirectUrl) {
      window.location.href = redirectUrl;
    } else if (submitForm) {
      submitForm.submit();
    }
  }

  async function saveAnswerToServer(questionId, selectedAnswer) {
    setSaveStatus("Saving...", "primary");
    try {
      const response = await fetch(saveUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          attempt_id: attemptId,
          question_id: questionId,
          selected_answer: selectedAnswer,
        }),
      });
      const data = await response.json();
      if (response.status === 409 && data.expired) {
        handleExpiryRedirect(data.redirect_url);
        return;
      }
      if (!response.ok || !data.ok) {
        setSaveStatus("Save failed — retry", "danger");
        return;
      }
      syncServerTimer(data.remaining_seconds);
      setSaveStatus("Answer saved", "success");
    } catch (err) {
      setSaveStatus("Offline — check connection", "danger");
    }
  }

  async function toggleReviewOnServer(questionId) {
    try {
      const response = await fetch(reviewUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({ question_id: questionId }),
      });
      const data = await response.json();
      if (response.status === 409 && data.expired) {
        handleExpiryRedirect(data.redirect_url);
        return;
      }
      if (!response.ok || !data.ok) return;

      if (data.marked) {
        reviewed.add(questionId);
      } else {
        reviewed.delete(questionId);
      }
      syncServerTimer(data.remaining_seconds);
      showQuestion(currentIndex);
    } catch (err) {
      setSaveStatus("Unable to update review flag", "danger");
    }
  }

  // Option selection handling
  panels.forEach((panel) => {
    const qid = Number(panel.dataset.questionId);
    const labels = Array.from(panel.querySelectorAll(".option-label"));
    const radios = Array.from(panel.querySelectorAll(".option-radio"));

    radios.forEach((radio) => {
      radio.addEventListener("change", () => {
        if (isSubmitting) return;
        const val = radio.value;
        answers[qid] = val;
        labels.forEach((lbl) => {
          lbl.classList.toggle("selected", lbl.dataset.option === val);
        });
        updateCountersAndPalette();
        saveAnswerToServer(qid, val);
      });
    });
  });

  // Navigation button listeners
  navButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => showQuestion(idx));
  });

  if (prevBtn) {
    prevBtn.addEventListener("click", () => showQuestion(currentIndex - 1));
  }
  if (nextBtn) {
    nextBtn.addEventListener("click", () => showQuestion(currentIndex + 1));
  }
  if (reviewBtn) {
    reviewBtn.addEventListener("click", () => {
      const qid = Number(panels[currentIndex].dataset.questionId);
      toggleReviewOnServer(qid);
    });
  }
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      const panel = panels[currentIndex];
      const qid = Number(panel.dataset.questionId);
      delete answers[qid];
      panel.querySelectorAll(".option-radio").forEach((r) => (r.checked = false));
      panel.querySelectorAll(".option-label").forEach((l) => l.classList.remove("selected"));
      updateCountersAndPalette();
      saveAnswerToServer(qid, null);
    });
  }

  // Update modal summary right before confirmation modal opens
  const submitModalEl = document.getElementById("confirmSubmitModal");
  if (submitModalEl) {
    submitModalEl.addEventListener("show.bs.modal", () => {
      updateCountersAndPalette();
    });
  }

  // Manual submit guard
  if (submitForm) {
    submitForm.addEventListener("submit", () => {
      isSubmitting = true;
    });
  }

  // Countdown timer synced against initial server deadline
  function formatTime(secs) {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    const mm = String(m).padStart(2, "0");
    const ss = String(s).padStart(2, "0");
    return h > 0 ? `${String(h).padStart(2, "0")}:${mm}:${ss}` : `${mm}:${ss}`;
  }

  function tickTimer() {
    const secsLeft = Math.max(0, Math.round((serverDeadlineMs - Date.now()) / 1000));
    if (timerEl) timerEl.textContent = formatTime(secsLeft);

    if (timerPill) {
      timerPill.classList.toggle("warning", secsLeft <= 300 && secsLeft > 60);
      timerPill.classList.toggle("danger", secsLeft <= 60);
    }

    if (secsLeft <= 0 && !isSubmitting) {
      isSubmitting = true;
      clearInterval(timerInterval);
      if (autoSubmitInput) autoSubmitInput.value = "1";
      setSaveStatus("Time expired! Submitting automatically...", "danger");
      if (submitForm) submitForm.submit();
    }
  }

  tickTimer();
  const timerInterval = setInterval(tickTimer, 1000);

  // Warn before accidental tab close while exam is active
  window.addEventListener("beforeunload", (e) => {
    if (!isSubmitting) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  // Render first question
  showQuestion(0);
}
