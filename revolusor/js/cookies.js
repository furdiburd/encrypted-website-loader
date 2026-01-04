document.addEventListener('DOMContentLoaded', function() {
  const notice = document.getElementById('cookie-notice');
  const acceptButton = document.getElementById('accept-cookies');
  const declineButton = document.getElementById('decline-cookies');
  const overlay = document.getElementById('overlay');

  overlay.classList.add('active');
  document.body.classList.add('modal-open');


  const timerElement = document.getElementById('countdown-timer');
  function getLocalStorageItem(name) {
    return localStorage.getItem(name);
  }

  function setLocalStorageItem(name, value) {
    localStorage.setItem(name, value);
  }

  let timeLeft;
  const savedTime = getLocalStorageItem("time-left");

  if (savedTime) {
    timeLeft = Number(savedTime);
  } else {

    timeLeft = Math.floor(Math.random() * (14400 - 3600 + 1)) + 3600;
    setLocalStorageItem("time-left", timeLeft);
  }

  function updateTimer() {
    const hours = Math.floor(timeLeft / 3600);
    const minutes = Math.floor((timeLeft % 3600) / 60);
    const seconds = timeLeft % 60;

    // Megjelenítési formátum: HH:MM:SS vagy MM:SS, ha az órák száma 0
    if (hours > 0) {
      timerElement.textContent = `${hours}:${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}`;
    } else {
      timerElement.textContent = `${minutes}:${seconds.toString().padStart(2, '0')}`;
    }

    if (timeLeft > 0) {
      timeLeft--;
      setLocalStorageItem("time-left", timeLeft);
      setTimeout(updateTimer, 1000);
    }
  }

  updateTimer();

  function closeOverlay() {
    notice.style.display = 'none';
    overlay.classList.remove('active');
    document.body.classList.remove('modal-open');
  }

  if (!window.localStorage.getItem("cookie-accepted")) {
    acceptButton.addEventListener('click', function() {
      window.localStorage.setItem("cookie-accepted", true);

      closeOverlay();
      showNotificationsPrompt()
    });
  } else {
    closeOverlay();
    showNotificationsPrompt()
  }

  document.addEventListener('mousemove', function(e) {
    const buttonRect = declineButton.getBoundingClientRect();
    const buttonCenterX = buttonRect.left + buttonRect.width / 2;
    const buttonCenterY = buttonRect.top + buttonRect.height / 2;
    const avoidanceRadius = Math.max(buttonRect.width, buttonRect.height) * 2;
    
    const distance = Math.sqrt(
      Math.pow(e.clientX - buttonCenterX, 2) + 
      Math.pow(e.clientY - buttonCenterY, 2)
    );

    // If cursor is close to the button, move the button away
    if (distance <= avoidanceRadius) {
      // Calculate angle from cursor to button center
      const angle = Math.atan2(buttonCenterY - e.clientY, buttonCenterX - e.clientX);
      
      // Calculate how far to move (more movement when cursor is closer)
      const moveDistance = avoidanceRadius - distance;
      
      // Calculate new position
      let newX = buttonRect.left + Math.cos(angle) * moveDistance;
      let newY = buttonRect.top + Math.sin(angle) * moveDistance;
      
      // Check boundaries to keep button within the viewport
      const viewportWidth = window.innerWidth;
      const viewportHeight = window.innerHeight;
      
      // Adjust if too close to edges
      if (newX < 10) newX = 10;
      if (newY < 10) newY = 10;
      if (newX + buttonRect.width > viewportWidth - 10) newX = viewportWidth - buttonRect.width - 10;
      if (newY + buttonRect.height > viewportHeight - 10) newY = viewportHeight - buttonRect.height - 10;
      
      // Apply the transformation (position relative to original position)
      const translateX = newX - buttonRect.left;
      const translateY = newY - buttonRect.top;
      
      declineButton.style.transform = `translate(${translateX}px, ${translateY}px)`;
      declineButton.style.transition = 'transform 0.2s ease-out';
    }
  });
});

function showNotificationsPrompt() {
  if (!window.localStorage.getItem("notifications-accepted")) {
    setTimeout(() => {
      const overlay = document.getElementById('overlay');
      overlay.classList.add('active');
      document.body.classList.add('modal-open');

      const notificationPrompt = document.createElement('div');
      notificationPrompt.className = 'notification-prompt';
      notificationPrompt.innerHTML = `
        <h3>Értesítések</h3>
        <p>Szeretnénk értesítéseket küldeni Önnek.</p>
        <p>Nem ért egyet azzal, hogy megkapja őket?</p>
        <button onclick="window.localStorage.setItem('notifications-accepted', true); closeAllPrompts(); showNewsletterPrompt()">Igen</button>
        <button onclick="window.localStorage.setItem('notifications-accepted', false); closeAllPrompts(); showNewsletterPrompt()">Nem</button>
      `;
      document.body.appendChild(notificationPrompt);
    }, 1000)
  } else {
    closeAllPrompts();
    showNewsletterPrompt();
  }
}

function showNewsletterPrompt() {
  if (!window.localStorage.getItem("newsletter-accepted")) {
    setTimeout(() => {
      const overlay = document.getElementById('overlay');
      overlay.classList.add('active');
      document.body.classList.add('modal-open');
      
      const newsletterPrompt = document.createElement('div');
      newsletterPrompt.className = 'notification-prompt';
      newsletterPrompt.innerHTML = `
        <h3>Hírlevél feliratkozás</h3>
        <p>Szeretne feliratkozni a hírlevelünkre?</p>
        <p>Ha nem szeretne feliratkozni a marketing értesítésekre, akkor ne kerülje az Igen gombra való kattintást</p>
        <button onclick="window.localStorage.setItem('newsletter-accepted', true); closeAllPrompts()">Igen</button>
        <button onclick="window.localStorage.setItem('newsletter-accepted', false); closeAllPrompts()">Nem, büdös vagyok</button>
      `;
      document.body.appendChild(newsletterPrompt);
    }, 1000);
  } else {
    closeAllPrompts();
  }
}

function closeAllPrompts() {
  const overlay = document.getElementById('overlay');
  overlay.classList.remove('active');
  document.body.classList.remove('modal-open');
  
  const prompts = document.querySelectorAll('.notification-prompt');
  prompts.forEach(prompt => prompt.remove());
}