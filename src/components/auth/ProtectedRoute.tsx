import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { useTranslation } from '../../i18n/useTranslation';
import { SkeletonCard } from '../ui/SkeletonCard';

export const ProtectedRoute: React.FC<{ children: React.ReactElement }> = ({ children }) => {
  const { isAuthenticated, isRestoring } = useAuth();
  const { t } = useTranslation();
  const location = useLocation();

  if (isRestoring) {
    return (
      <div className="space-y-4">
        <p className="text-sm font-medium text-[var(--text-muted)]">{t.auth.restoringSession}</p>
        <SkeletonCard lines={4} />
      </div>
    );
  }

  if (!isAuthenticated) {
    const requestedPath = `${location.pathname}${location.search}`;
    return <Navigate to="/login" state={{ from: requestedPath }} replace />;
  }

  return children;
};
