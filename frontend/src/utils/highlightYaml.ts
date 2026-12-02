import hljs from 'highlight.js/lib/core';
import yamlLanguage from 'highlight.js/lib/languages/yaml';
import 'highlight.js/styles/default.css';

hljs.registerLanguage('yaml', yamlLanguage);

// Returns highlight.js HTML for the YAML source (input is escaped by highlight.js).
export function highlightYaml(source: string): string {
  return hljs.highlight(source, { language: 'yaml' }).value;
}
