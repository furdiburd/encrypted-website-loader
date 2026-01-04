document.addEventListener('DOMContentLoaded', function() {
  const chatIcon = document.createElement('div');
  chatIcon.className = 'floating-chat-icon';
  chatIcon.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" fill="currentColor" viewBox="0 0 16 16"><path d="M8 15c4.418 0 8-3.134 8-7s-3.582-7-8-7-8 3.134-8 7c0 1.76.743 3.37 1.97 4.6-.097 1.016-.417 2.13-.771 2.966-.079.186.074.394.273.362 2.256-.37 3.597-.938 4.18-1.234A9.06 9.06 0 0 0 8 15z"/></svg>';
  document.body.appendChild(chatIcon);


  const chatWindow = document.createElement('div');
  chatWindow.className = 'floating-chat-window';
  chatWindow.style.display = 'none';
  

  const chatHeader = document.createElement('div');
  chatHeader.className = 'chat-header';
  chatHeader.innerHTML = '<h4>Ügyfélszolgálati Chat</h4><button class="close-chat">&times;</button>';
  chatWindow.appendChild(chatHeader);
  

  const chatMessages = document.createElement('div');
  chatMessages.className = 'chat-messages';
  chatWindow.appendChild(chatMessages);

  const chatInputArea = document.createElement('div');
  chatInputArea.className = 'chat-input-area';
  chatInputArea.innerHTML = `
    <input type="text" id="floating-chat-input" placeholder="Írja be üzenetét...">
    <button id="floating-chat-send">Küldés</button>
  `;
  chatWindow.appendChild(chatInputArea);
  document.body.appendChild(chatWindow);

  chatIcon.addEventListener('click', function() {
    if (chatWindow.style.display === 'none') {
      chatWindow.style.display = 'flex';
      if (chatMessages.children.length === 0) {
        addMessage('Ügyfélszolgálat', 'Ügyfélszolgálatunk a nap 24 órájában elérhető. Miben segíthetünk ma?');
      }
 } else {
      chatWindow.style.display = 'none';
    }
  });
  
  // Close chat when close button is clicked
  const closeButton = chatWindow.querySelector('.close-chat');
  closeButton.addEventListener('click', function() {
    chatWindow.style.display = 'none';
  });
  
  // Send message when send button is clicked
  const sendButton = document.getElementById('floating-chat-send');
  const chatInput = document.getElementById('floating-chat-input');
  
  sendButton.addEventListener('click', sendMessage);
  chatInput.addEventListener('keypress', function(e) {
    if (e.key === 'Enter') {
      sendMessage();
    }
  });
  
  function sendMessage() {
    const message = chatInput.value.trim();
    if (message) {
      addMessage('Ön', message);
      chatInput.value = '';

      setTimeout(() => {
        addMessage('Ügyfélszolgálat', 'Köszönjük az üzenetét. Egyik munkatársunk hamarosan felveszi Önnel a kapcsolatot. Az átlagos várakozási idő jelenleg 1:37 perc. Köszönjük türelmét!');
      }, 1000);
    }
  }

  function addMessage(sender, text) {
    const messageElement = document.createElement('div');
    messageElement.className = 'chat-message';
    messageElement.innerHTML = `<strong>${sender}:</strong> ${text}`;
    chatMessages.appendChild(messageElement);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }
});
