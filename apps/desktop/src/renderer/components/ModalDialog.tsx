import { useEffect, useId, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';

export interface ModalDialogProps {
  open: boolean;
  title: string;
  subtitle?: string;
  wide?: boolean;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}

/**
 * Native <dialog> modal strictly following Modern Web Guidance:
 * - Opened via `dialogRef.current?.showModal()` and closed via `close()`.
 * - Named with `aria-labelledby` pointing to an `<h1>` heading.
 * - Zero redundant `role="dialog"` or `aria-modal` attributes.
 * - Resets `dialog.returnValue = ''` on close so stale return values never leak.
 */
export function ModalDialog({
  open,
  title,
  subtitle,
  wide = false,
  onClose,
  children,
  footer,
}: ModalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const onCloseRef = useRef(onClose);
  const notifiedCloseRef = useRef(false);
  const titleId = useId();

  onCloseRef.current = onClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const isDialogOpen = dialog.open || dialog.hasAttribute('open');
    if (open) {
      notifiedCloseRef.current = false;
      if (!isDialogOpen) {
        dialog.showModal();
      }
    } else if (isDialogOpen) {
      notifiedCloseRef.current = true;
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      dialog.returnValue = '';
      if (notifiedCloseRef.current) {
        return;
      }
      notifiedCloseRef.current = true;
      onCloseRef.current();
    };

    dialog.addEventListener('close', handleClose);
    return () => {
      dialog.removeEventListener('close', handleClose);
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className={wide ? 'deck-dialog deck-dialog--wide' : 'deck-dialog'}
    >
      <div className="deck-dialog__header">
        <div>
          <h1 id={titleId} className="deck-dialog__title">
            {title}
          </h1>
          {subtitle ? <p className="deck-dialog__subtitle">{subtitle}</p> : null}
        </div>
        <button
          type="button"
          className="btn btn--sm"
          aria-label="Close modal"
          onClick={() => {
            const dialog = dialogRef.current;
            if (dialog && (dialog.open || dialog.hasAttribute('open'))) {
              dialog.close();
            } else if (!notifiedCloseRef.current) {
              notifiedCloseRef.current = true;
              onCloseRef.current();
            }
          }}
        >
          <X size={15} aria-hidden="true" />
        </button>
      </div>
      <div className="deck-dialog__body">{children}</div>
      {footer ? <div className="deck-dialog__footer">{footer}</div> : null}
    </dialog>
  );
}
