import { useEffect, useId, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';

export interface ModalDialogProps {
  open: boolean;
  title: string;
  subtitle?: string;
  wide?: boolean;
  disableClose?: boolean;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}

const FOCUSABLE_FIELD_SELECTOR =
  'input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusInitialModalControl(dialog: HTMLDialogElement): void {
  const explicitTarget = dialog.querySelector<HTMLElement>(
    '[autofocus]:not([disabled]), [data-autofocus="true"]:not([disabled])',
  );
  if (explicitTarget) {
    explicitTarget.focus();
    return;
  }

  const body = dialog.querySelector<HTMLElement>('.deck-dialog__body');
  const bodyTarget = body?.querySelector<HTMLElement>(FOCUSABLE_FIELD_SELECTOR);
  if (bodyTarget) {
    bodyTarget.focus();
    return;
  }

  const fallback = dialog.querySelector<HTMLElement>(
    'button:not([disabled]), [tabindex]:not([tabindex="-1"])',
  );
  fallback?.focus();
}

/**
 * Native <dialog> modal strictly following Modern Web Guidance:
 * - Opened via `dialogRef.current?.showModal()` and closed via `close()`.
 * - Named with `aria-labelledby` pointing to an `<h1>` heading.
 * - Zero redundant `role="dialog"` or `aria-modal` attributes.
 * - Resets `dialog.returnValue = ''` on close so stale return values never leak.
 * - Supports `disableClose` to block Esc/backdrop/close-button dismissal during async submits,
 *   and re-applies initial focus cleanly each time the modal opens.
 */
export function ModalDialog({
  open,
  title,
  subtitle,
  wide = false,
  disableClose = false,
  onClose,
  children,
  footer,
}: ModalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const onCloseRef = useRef(onClose);
  const openRef = useRef(open);
  const disableCloseRef = useRef(disableClose);
  const notifiedCloseRef = useRef(false);
  const titleId = useId();

  onCloseRef.current = onClose;
  openRef.current = open;
  disableCloseRef.current = disableClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    dialog.setAttribute('closedby', disableClose ? 'none' : 'closerequest');
  }, [disableClose]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const isDialogOpen = dialog.open || dialog.hasAttribute('open');
    if (open) {
      notifiedCloseRef.current = false;
      if (!isDialogOpen) {
        dialog.showModal();
      }
      focusInitialModalControl(dialog);
    } else if (isDialogOpen) {
      notifiedCloseRef.current = true;
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleCancel = (e: Event) => {
      if (disableCloseRef.current) {
        e.preventDefault();
      }
    };

    const handleClose = () => {
      dialog.returnValue = '';
      if (notifiedCloseRef.current) {
        return;
      }
      if (disableCloseRef.current && openRef.current) {
        try {
          if (!dialog.open && !dialog.hasAttribute('open')) {
            dialog.showModal();
          }
        } catch {
          // Ignore if detached during unmount
        }
        return;
      }
      notifiedCloseRef.current = true;
      onCloseRef.current();
    };

    dialog.addEventListener('cancel', handleCancel);
    dialog.addEventListener('close', handleClose);
    return () => {
      dialog.removeEventListener('cancel', handleCancel);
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
          disabled={disableClose}
          onClick={() => {
            if (disableCloseRef.current) return;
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
