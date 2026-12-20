import React from 'react';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, X } from 'lucide-react';

interface ConfirmModalProps {
  isOpen: boolean;
  title: string;
  message: string;
  onConfirm: () => void;
  onCancel: () => void;
  danger?: boolean;
}

export const ConfirmModal: React.FC<ConfirmModalProps> = ({
  isOpen,
  title,
  message,
  onConfirm,
  onCancel,
  danger = true,
}) => {
  const { t } = useTranslation();
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white border border-[#E2E8F0] rounded-[8px] overflow-hidden">
        <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between bg-slate-50">
          <div className="flex items-center gap-2 text-sm font-bold text-[#0F1E36]">
            <AlertTriangle className={`w-4 h-4 ${danger ? 'text-[#DC2626]' : 'text-[#2563EB]'}`} />
            <span>{title}</span>
          </div>
          <button type="button" onClick={onCancel} className="p-1 text-slate-500 hover:bg-slate-200 rounded-[4px]">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-4 text-xs text-slate-700 leading-relaxed">{message}</div>
        <div className="px-4 py-3 border-t border-[#E2E8F0] bg-slate-50 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-1.5 text-xs font-semibold text-slate-700 bg-white border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
          >
            {t('common.cancel')}
          </button>
          <button
            type="button"
            onClick={() => {
              onConfirm();
              onCancel();
            }}
            className={`px-3.5 py-1.5 text-xs font-semibold text-white rounded-[4px] ${
              danger ? 'bg-[#DC2626] hover:bg-red-700' : 'bg-[#2563EB] hover:bg-blue-700'
            }`}
          >
            {t('common.confirm')}
          </button>
        </div>
      </div>
    </div>
  );
};
