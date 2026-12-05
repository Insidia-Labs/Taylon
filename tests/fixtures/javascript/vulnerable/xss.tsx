export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // expect: js/xss
}

export function render(el: HTMLElement, name: string) {
  el.innerHTML = `<b>${name}</b>`; // expect: js/xss
  el.insertAdjacentHTML("beforeend", name); // expect: js/xss
  document.write(name); // expect: js/xss
}
