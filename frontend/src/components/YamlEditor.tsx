import { useMemo, useRef } from 'react';
import { highlightYaml } from '../utils/highlightYaml';
import styles from './yamlEditor.module.css';

// An editable YAML editor with highlight.js syntax highlighting. A transparent <textarea>
// (which owns editing, selection, undo and accessibility) sits exactly on top of a highlighted
// <pre>; the two share font metrics and padding, and the <pre> follows the textarea's scroll.
export function YamlEditor({
  value,
  onChange,
  label,
  height = 480,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  height?: number | string;
}) {
  const preRef = useRef<HTMLPreElement>(null);

  // A trailing newline in a <pre> doesn't create an empty last line the way it does in a
  // textarea - pad it so the two stay the same height and the caret line is highlighted.
  const highlighted = useMemo(() => highlightYaml(value) + '\n ', [value]);

  return (
    <div className={styles.editor} style={{ height }}>
      <pre ref={preRef} className={styles.highlight} aria-hidden="true">
        <code className="hljs language-yaml" dangerouslySetInnerHTML={{ __html: highlighted }} />
      </pre>
      <textarea
        className={styles.input}
        aria-label={label}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onScroll={(event) => {
          if (preRef.current) {
            preRef.current.scrollTop = event.currentTarget.scrollTop;
            preRef.current.scrollLeft = event.currentTarget.scrollLeft;
          }
        }}
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        autoCorrect="off"
        wrap="off"
      />
    </div>
  );
}
