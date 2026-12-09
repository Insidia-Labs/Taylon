const resetToken = Math.random().toString(36).slice(2); // expect: js/insecure-random

function generateSessionId() {
  return Math.floor(Math.random() * 1e16).toString(16); // expect: js/insecure-random
}

const makeNonce = () => Math.random().toString(36); // expect: js/insecure-random
