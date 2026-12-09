import DOMPurify from "dompurify";

export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function render(el: HTMLElement, name: string) {
  el.textContent = name;
  el.innerHTML = "<b>static</b>";
}
