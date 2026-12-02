import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { YamlEditor } from '../src/components/YamlEditor';

function ControlledEditor({ initial }: { initial: string }) {
  const [value, setValue] = useState(initial);
  return <YamlEditor label="YAML" value={value} onChange={setValue} />;
}

const highlightLayer = (container: HTMLElement) => container.querySelector('pre code')!;

describe('YamlEditor', () => {
  it('re-highlights as the user types', async () => {
    const user = userEvent.setup();
    const { container } = render(<ControlledEditor initial="Description: abc" />);

    const textarea = screen.getByRole('textbox', { name: 'YAML' });
    expect(textarea).toHaveValue('Description: abc');
    expect(highlightLayer(container).querySelector('.hljs-attr')).toHaveTextContent('Description');

    await user.type(textarea, '\nCategory: Custom');
    expect(textarea).toHaveValue('Description: abc\nCategory: Custom');
    const keys = [...highlightLayer(container).querySelectorAll('.hljs-attr')].map(
      (el) => el.textContent
    );
    expect(keys).toEqual(['Description:', 'Category:']);
  });

  it('escapes markup in the source', () => {
    const { container } = render(<ControlledEditor initial={'note: "<img src=x>"'} />);
    expect(highlightLayer(container).querySelector('img')).toBeNull();
    expect(highlightLayer(container)).toHaveTextContent('<img src=x>');
  });

  it('keeps the highlight layer scrolled with the textarea', () => {
    const { container } = render(<ControlledEditor initial="a: 1" />);
    const textarea = screen.getByRole('textbox', { name: 'YAML' });

    textarea.scrollTop = 120;
    textarea.scrollLeft = 40;
    fireEvent.scroll(textarea);

    const pre = container.querySelector('pre')!;
    expect(pre.scrollTop).toBe(120);
    expect(pre.scrollLeft).toBe(40);
    expect(pre).toHaveAttribute('aria-hidden', 'true');
  });
});
