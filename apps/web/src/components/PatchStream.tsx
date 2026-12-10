import { useEffect, useRef } from 'react';
import type { WireLine } from '../flow/useAlex';

/** Fluxo de alterações json-render em JSONL: oculto por padrão, aberto quando solicitado. */
export function PatchStream({ open, wire }: { open: boolean; wire: WireLine[] }) {
  const body = useRef<HTMLDivElement>(null);
  const total = wire.length ? wire[wire.length - 1].n : 0;

  useEffect(() => {
    if (open && body.current) body.current.scrollTop = body.current.scrollHeight;
  }, [open, total]);

  return (
    <aside id="stream" className="stream" aria-label="Fluxo de alterações json-render" inert={!open}>
      <div className="stream-in">
        <div className="stream-head">
          <span><b>json-render</b> · RFC 6902</span>
          <span>{total} {total === 1 ? 'alteração' : 'alterações'}</span>
        </div>
        <div ref={body} className="stream-body">
          {wire.length === 0 ? (
            <p className="stream-empty">Cada elemento que o Alex desenha aparece aqui em tempo real. Escolha um propósito.</p>
          ) : (
            wire.map(({ n, op, path, value }) => (
              <div className="wire" key={n}>
                {'{"op":'}<span className="op">{op}</span>
                {',"path":'}<span className="path">{path}</span>
                {value !== undefined && <>{',"value":'}<span className="val">{value}</span></>}
                {'}'}
              </div>
            ))
          )}
        </div>
      </div>
    </aside>
  );
}
