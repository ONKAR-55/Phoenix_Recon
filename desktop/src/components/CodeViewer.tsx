import React, { useMemo } from 'react';
import { tokenizeCodeLine } from '../utils/syntax';

interface CodeViewerProps {
  content: string;
  startLine?: number;
  highlightLine?: number | null;
}

export const CodeViewer: React.FC<CodeViewerProps> = ({
  content,
  startLine = 1,
  highlightLine = null,
}) => {
  const lines = useMemo(() => content.split(/\r?\n/), [content]);

  return (
    <div className="code-scroll" role="region" aria-label="Source code viewer">
      {lines.map((line, idx) => {
        const lineNumber = startLine + idx;
        const isHighlighted = highlightLine !== null && lineNumber === highlightLine;
        const tokens = tokenizeCodeLine(line);
        return (
          <div
            key={lineNumber}
            data-line={lineNumber}
            className={`code-line${isHighlighted ? ' highlighted' : ''}`}
          >
            <span className="code-gutter">{lineNumber}</span>
            <span>
              {tokens.map((token, tokIdx) =>
                token.kind === 'plain' ? (
                  <React.Fragment key={tokIdx}>{token.text}</React.Fragment>
                ) : (
                  <span key={tokIdx} className={`tok-${token.kind}`}>
                    {token.text}
                  </span>
                ),
              )}
            </span>
          </div>
        );
      })}
    </div>
  );
};
